# 电商直播话术合规校验服务 · 接口契约 v0.32.0

固定输入输出格式，所有调用方（开发者、Agent、第三方系统）按本标准对接。

## 1. 请求规范

- 接口路径：`/api/v1/ecommerce/compliance/check`
- 请求方式：`POST`
- Content-Type：`application/json`
- 文本长度上限：5000 字符（`MAX_TEXT_LENGTH` 可配置，超出返回 1001）
- 限流：单实例默认 10 次/分钟；启用多租户后按 `tenant` 计数，未启用时按客户端 IP；`RATE_LIMIT_PER_MINUTE` 全局调整，`API_KEYS[].rate_limit` 按租户覆盖，`0` 关闭
- 限流存储：`RATE_LIMIT_BACKEND=memory`（默认，单进程内存）或 `sqlite`（`RATE_LIMIT_DB_PATH` 必填，`RATE_LIMIT_BUSY_TIMEOUT_MS` 默认 5000），SQLite 模式可跨 API/MCP 进程与重启共享滑动窗口；存储不可用时失败关闭返回 HTTP 503 / code `1008`（`msg="rate limit unavailable"`）
- 鉴权：配置 `API_KEY`、`API_KEYS` 或 `API_KEYS_FILE` 后需带请求头 `X-API-Key`，未配置不校验；`API_KEYS_FILE` 支持原子替换热重载，加载失败时失败关闭返回 HTTP 503 / code `1009`（`msg="auth store unavailable"`）；v0.10.0 起同一租户可配置多条 key 重叠轮换（`role`/`rate_limit` 必须一致，共享限流配额），可选 `expires_at`（UTC ISO-8601）到期后该 key 自动返回 401 / code `1004`
- 请求体上限：默认 `1048576` 字节（`MAX_REQUEST_BYTES` 可配置），超限返回 HTTP 413 / code `1007`
- 通用响应头：`X-Request-ID`（客户端可透传合法 ID，否则服务生成）、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`、`Permissions-Policy`；`/api/*` 响应带 `Cache-Control: no-store`
- 探针：`GET /healthz` 进程存活与依赖摘要（含 `audit`、`rate_limit` 与 `auth` 概要）；`GET /readyz` 仅在规则、审计、限流与鉴权存储均健康时返回 200 且 `status="ready"`，否则返回 503 且 `status="not_ready"`，供容器与负载均衡摘流
- 启动期审计预检：`AUDIT_VERIFY_ON_START` 默认 `1`（生产环境必须为 `1`），API 与 MCP 启动时全量校验全部归档段与当前文件的哈希链、锚点与锚点历史；失败以 `AuditStartupVerificationError` 拒绝启动，避免在损坏或被篡改的审计历史上继续写入
- 审计存储空间保护：`AUDIT_MIN_FREE_BYTES` 默认 `67108864`（64 MiB，`0` 关闭，生产必须大于 `0`），启动期剩余空间不足抛 `AuditStorageSpaceError` 拒绝启动，运行期写前校验 `剩余空间 >= 阈值 + 本条记录字节数`，不足时拒绝写入并计入失败关闭（REST 503 / code `1006`，`/healthz` degraded、`/readyz` 503）
- 审计写入落盘耐久：`AUDIT_FSYNC` 默认 `1`（开启，生产必须为 `1`），每条审计记录写入后执行 `flush` + `fsync` 成功才更新锚点；`fsync` 失败时回滚本次追加、不更新锚点并计入失败关闭（REST 503 / code `1006`，`/healthz` degraded、`/readyz` 503）
- 审计目录项落盘耐久：`AUDIT_FSYNC=1` 时在 POSIX 平台对审计父目录（追加/轮转后）、锚点父目录（`os.replace` 后）与锚点历史父目录（追加后）执行 `fsync`，固化新建、重命名与原子替换产生的目录项；Windows 开发环境自动跳过；失败按写入/锚点失败关闭并自动恢复
- 运行时审计保留对账：`POST /api/v1/audit/retention/reconcile`（v0.19.0 新增）按当前配置立即执行一次保留对账（写/升级签名清单、裁剪超限归档段与残留孤儿段），仅 `admin` 可调用，不写审计记录、不占限流配额；失败返回 HTTP 503 / code `1010` 并使 `/healthz` 降级、`/readyz` 503，下一次成功对账恢复
- 审计保留周期自动对账：`AUDIT_RETENTION_AUTO_INTERVAL_SECONDS`（非负整数秒，默认 `0` 关闭）大于 0 时，API 与 MCP 启动后由后台守护线程按周期执行与手动对账相同的保留对账；失败记录 `auto_retention_error` 并使 `/healthz` 降级、`/readyz` 503，下一周期成功自动恢复；多进程部署通过审计 `.lock` 跨进程文件锁串行且幂等
- 自动对账调度运行时暂停/恢复：`POST /api/v1/audit/retention/auto/pause` 与 `POST /api/v1/audit/retention/auto/resume`（v0.26.0 新增）仅 `admin` 可调用，不写审计、不占限流配额；暂停清空下一周期截止时间并保留调度线程，`auto_retention_scheduler_running=true`、`auto_retention_paused=true`，看门狗不误报 `overdue`/`scheduler_degraded`；恢复按当前连续失败退避与抖动重新计算下一周期并唤醒等待；未启用自动调度或调度线程未运行时返回 HTTP 409 / code `1011`；v0.28.0 新增可选 `AUDIT_RETENTION_AUTO_CONTROL_PATH`，配置后多进程共享持久化暂停/恢复状态、重启恢复持久化暂停态、序号防回滚，状态损坏/缺失/回滚/写失败返回 HTTP 503 / code `1010`（未配置时保持进程内行为）；v0.29.0 新增可选 `AUDIT_RETENTION_AUTO_CONTROL_ANCHOR_PATH` 追加式单调锚链，绑定控制序号与状态哈希，检出仅替换/回滚状态文件、锚链截短/替换/篡改/缺失并失败关闭（HTTP 503 / code `1010`）；v0.30.0 新增可选 `AUDIT_RETENTION_AUTO_CONTROL_WITNESS_PATH` 外部见证 JSONL 前缀（独立 `audit_witness` 卷），检出状态与整份锚链一起回滚到旧前缀，见证滞后自动补齐、见证篡改/缺失/超前失败关闭（HTTP 503 / code `1010`）；v0.31.0 新增可选 `AUDIT_RETENTION_AUTO_CONTROL_WITNESS_PIN_PATH` 只读外部见证钉住检查点，检出状态、整份锚链与见证三文件一起回滚到低于钉住检查点的旧前缀，钉住检查点缺失/篡改/超前失败关闭（HTTP 503 / code `1010`）；v0.32.0 新增运维脚本 `scripts/advance_control_witness_pin.py` 单调推进只读钉住检查点（校验见证与既有钉住一致性，拒绝回退/错配/损坏/符号链接，同目标幂等，原子替换并保留权限），暂停/恢复响应新增第 29 个字段 `control_witness_pin_lag_entries`，状态新增 `auto_retention_control_witness_pin_lag_entries`，指标新增 `ecommerce_compliance_audit_auto_retention_control_witness_pin_lag_entries`（钉住文件外部原子推进后热更新，仅诊断观测不触发失败关闭）
- 指标：`GET /metrics` 暴露请求总数、5xx 错误、按状态码响应计数 `ecommerce_compliance_http_responses_total{status}`、in-flight、延迟直方图、审计状态指标、限流指标（`ecommerce_compliance_rate_limit_backend_info{backend}`、`ecommerce_compliance_rate_limit_healthy`、`ecommerce_compliance_rate_limit_rejections_total`、`ecommerce_compliance_rate_limit_store_errors_total`）与 API Key 存储指标（`ecommerce_compliance_auth_healthy`、`ecommerce_compliance_auth_source_info{source}`、`ecommerce_compliance_auth_file_configured`、`ecommerce_compliance_auth_keys`、`ecommerce_compliance_auth_active_keys`、`ecommerce_compliance_auth_expired_keys`、`ecommerce_compliance_auth_reloads_total`、`ecommerce_compliance_auth_reload_errors_total`、`ecommerce_compliance_auth_store_errors_total`）；鉴权规则与 `/metrics` 原有约定一致

请求体：

```json
{
  "text": "这款面霜七天根治皱纹，全网最低价，央视推荐",
  "options": {
    "return_suggestion": true,
    "industry": "general",
    "platform": "douyin"
  }
}
```

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| text | string | 是 | 待检测文本，建议 ≤ 5000 字符 |
| options.return_suggestion | bool | 否 | 是否返回改写建议，默认 `true` |
| options.industry | string | 否 | `general` / `jadeite` / `cosmetics` / `food`，默认 `general` |
| options.platform | string | 否 | `douyin` / `kuaishou` / `shipinhao` / `taobao`，默认 `douyin` |

`industry` 与 `platform` 决定加载哪些行业/平台专项规则；通用规则在所有组合下都生效。

## 2. 响应规范

```json
{
  "code": 0,
  "msg": "success",
  "data": {
    "risk_level": "high",
    "is_compliant": false,
    "hit_count": 2,
    "hit_rules": [
      {
        "type": "medical_efficacy",
        "name": "医疗/功效宣称",
        "scope": "all",
        "risk_level": "high",
        "keyword": "根治",
        "position": [6, 8],
        "description": "非医疗/保健食品不得宣称疾病治疗或保健功效，删除功效表述。",
        "legal_basis": "《广告法》第17条/《食品安全法》"
      },
      {
        "type": "absolute_term",
        "name": "绝对化用语",
        "scope": "all",
        "risk_level": "high",
        "keyword": "全网最",
        "position": [11, 14],
        "description": "删除绝对化表述，改为可举证的客观描述（如“本店热销款”“很多顾客回购”），或提供权威证明。",
        "legal_basis": "《广告法》第9条"
      }
    ],
    "suggestion": "1. 医疗/功效宣称：非医疗/保健食品不得宣称疾病治疗或保健功效，删除功效表述；2. 绝对化用语：删除绝对化表述，改为可举证的客观描述（如“本店热销款”“很多顾客回购”），或提供权威证明"
  }
}
```

字段约定：

- `type`：规则组标识，当前 24 组，取值见 `/api/v1/ecommerce/rules`。
- `keyword`：命中的规则词或正则匹配片段，保留原文形态（可能是「最 好」「NO·1」这类绕过写法）。
- `position`：`[start, end]`，0 起始、左闭右开，按 Unicode 字符计，不是字节；`start`/`end` 对应原文下标。
- `hit_rules`：按风险等级降序、同级按 `position[0]` 升序；重叠片段只保留最严重、最长的一条。
- `risk_level`：`high` / `medium` / `low` / `none`，取所有命中项的最高级，无命中为 `none`。
- `is_compliant`：无 `high`、`medium` 命中时为 `true`；仅有 `low` 命中时仍为 `true`，由业务方自行决定是否放行。
- `hit_count`：去重后的命中条数，同一关键词在不同位置出现计多次。
- `suggestion`：优先给词级替换（如「最好」→「比较受欢迎 / 本店热销」），无替换词时按规则组给一次整类建议；`return_suggestion=false` 时返回空字符串。

## 3. 批量检测

- 路径：`/api/v1/ecommerce/compliance/check/batch`
- 请求方式：`POST`
- 单次最多 50 条（`MAX_BATCH_SIZE` 可配置），单条长度上限同单条检测
- 任意一条为空或超长，整批返回 1001，`msg` 带下标（如 `texts[3] is empty`）
- `options` 与单条检测一致，`industry`/`platform` 作用于整批

请求体：

```json
{
  "texts": ["这款面霜七天根治皱纹", "这款杯子容量 500 毫升"],
  "options": {
    "return_suggestion": true,
    "industry": "general",
    "platform": "douyin"
  }
}
```

响应：

```json
{
  "code": 0,
  "msg": "success",
  "data": {
    "total": 2,
    "compliant_count": 1,
    "non_compliant_count": 1,
    "risk_level": "high",
    "total_hits": 1,
    "results": [
      {
        "index": 0,
        "risk_level": "high",
        "is_compliant": false,
        "hit_count": 1,
        "hit_rules": [
          {
            "type": "medical_efficacy",
            "name": "医疗/功效宣称",
            "scope": "all",
            "risk_level": "high",
            "keyword": "根治",
            "position": [6, 8],
            "description": "非医疗/保健食品不得宣称疾病治疗或保健功效，删除功效表述。",
            "legal_basis": "《广告法》第17条/《食品安全法》"
          }
        ],
        "suggestion": "1. 医疗/功效宣称：非医疗/保健食品不得宣称疾病治疗或保健功效，删除功效表述"
      },
      {
        "index": 1,
        "risk_level": "none",
        "is_compliant": true,
        "hit_count": 0,
        "hit_rules": [],
        "suggestion": ""
      }
    ]
  }
}
```

- `results` 顺序与请求 `texts` 一致，`index` 为原始下标。
- 顶层 `risk_level` 取所有条目的最高级；`total_hits` 为各条命中数之和。

## 4. 规则查询

`GET /api/v1/ecommerce/rules`

```json
{
  "code": 0,
  "msg": "success",
  "data": {
    "rule_version": "v1.7",
    "update_date": "2026-12-18",
    "group_count": 24,
    "keyword_count": 385,
    "pattern_count": 34,
    "industries": ["cosmetics", "food", "general", "jadeite"],
    "platforms": ["douyin", "kuaishou", "shipinhao", "taobao"],
    "groups": [
      {
        "type": "absolute_term",
        "name": "绝对化用语",
        "scope": "all",
        "legal_basis": "《广告法》第9条",
        "risk_level": "high",
        "description": "删除绝对化表述，改为可举证的客观描述（如“本店热销款”“很多顾客回购”），或提供权威证明。",
        "keyword_count": 54,
        "pattern_count": 5
      }
    ]
  }
}
```

只返回类目、法规依据与词条/正则数量，具体词表由 `rules/ecommerce_rules.json` 维护。

## 5. 多租户鉴权、限流与审计

### 5.1 多租户 API Key

`API_KEYS` 为 JSON 数组，每项字段：

| 字段 | 必填 | 说明 |
|---|---|---|
| `key` | 是 | 请求头 `X-API-Key` 密钥；不可重复 |
| `tenant` | 否 | 租户标识，默认 `key-<sha256前8位>`；规则 `^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`；同租户允许多条 key（用于重叠轮换），但其 `role` 与 `rate_limit` 必须完全一致，否则配置校验失败 |
| `role` | 否 | `tenant`（默认）或 `admin`；`admin` 可查看全部租户审计数据（摘要、明细、完整性校验） |
| `rate_limit` | 否 | 该租户每分钟请求数，非负整数，`0` 不限流；缺省用全局值；同租户多条 key 共享同一限流桶 |
| `expires_at` | 否 | 可选 UTC ISO-8601 时间戳（`Z` 或 `+00:00`，如 `2027-01-01T00:00:00Z`）；到达该时刻起该 key 认证返回 401 / code `1004`，但配置仍可保留在文件中；格式非法（非 UTC 偏移、缺时区、日期不存在等）时启动/重载校验失败并沿用失败关闭 |

旧 `API_KEY` 保持兼容：映射为 `tenant="default"`、`role="admin"` 的密钥；若 `API_KEYS` 已占用 `default` 租户或包含同一 key，则忽略旧 key。配置非法时服务启动失败（快速暴露错误配置）。密钥比较使用常量时间比较，响应与审计中不返回原始 key。

v0.10.0 起支持**同租户多密钥重叠轮换**与**密钥过期**：同一租户可在 `API_KEYS`/`API_KEYS_FILE` 中同时保留旧 key 与新 key（`role` 与 `rate_limit` 必须一致），两条 key 均可通过认证、共享 `tenant:<tenant>` / `mcp:tenant:<tenant>` 限流配额，审计记录仍以各自 `key_id`（sha256 前 8 位）区分；给旧 key 设置 `expires_at` 后，无需再次改写文件，到达过期时刻即自动拒绝（常量时间比较后按当前 UTC 时间判断，过期 key 返回 401 / code `1004` / 与无效 key 相同错误文案，不泄露 key 是否存在或何时过期）；随后把旧 key 从文件移除即可完成轮换。`/healthz` 与 MCP `/healthz` 的 `auth` 字段在原有字段外增加 `active`（未过期 key 数）与 `expired`（已过期 key 数），`keys` 为加载到的总条目数；当存储已启用且全部 key 过期时 `healthy=false`、`/healthz` 标记 `degraded`、`/readyz` 返回 503 `checks.auth=failed`；生产启动校验会拒绝没有任何未过期 key 的配置（`API key store has no active (non-expired) keys`）。`/metrics` 同步新增 `ecommerce_compliance_auth_active_keys` 与 `ecommerce_compliance_auth_expired_keys` 两个 gauge，原 `ecommerce_compliance_auth_keys` 表示加载到的总条目数。

v0.9.0 起支持 `API_KEYS_FILE` 密钥文件热重载：文件内容是与 `API_KEYS` 相同的 JSON 数组，必须为非空数组；**设置 `API_KEYS_FILE` 后完全替代 `API_KEY` 与 `API_KEYS`**（不叠加，避免旧密钥在轮换后继续有效）。服务在每次鉴权请求与探针访问时按文件 stat 指纹（设备/inode/mtime/ctime/大小）检测变化；建议使用“写临时文件 → 原子 rename”的方式替换文件，API 与 MCP 各自在下次请求时自动加载新快照，无需重启即可完成密钥轮换或撤销。启动时文件缺失、不可读、非 UTF-8、非法 JSON、字段校验失败或数组为空会导致启动失败；运行期出现同类错误或文件被删除时**认证失败关闭**（不使用旧密钥继续放行）：REST 返回 HTTP 503 / code `1009` / `msg="auth store unavailable"`，MCP HTTP `/mcp` 返回 HTTP 503 / JSON-RPC error `-32010`，MCP 工具层抛出 `auth store unavailable` 并写入审计 `code=1009`/`status=503`。运行期坏文件不重复累计失败重载计数（同一文件快照只计一次），恢复为合法文件后自动恢复；`/healthz` 的 `auth` 字段返回 `source`（`file`/`env`/`none`）、`enabled`、`healthy`、`file_configured`、`keys`、`generation`（文件内容 sha256 前 12 位）、`reloads`、`reload_errors`、`last_error`（脱敏，不含 key 与路径）。文件模式为单机/共享卷机制，不提供跨主机配置中心语义。

### 5.2 租户限流

启用鉴权后按 `tenant:<tenant>` 计数，各租户配额互相独立；未启用鉴权时按 `ip:<client_host>` 计数。`POST /api/v1/ecommerce/compliance/check`、`POST .../check/batch`、`GET /api/v1/ecommerce/rules` 计入配额；`GET /api/v1/audit/summary`、`GET /api/v1/audit/entries` 只鉴权、不占用检测配额；`/metrics` 只鉴权且仅 `admin` 可读（多租户模式）。

v0.8.0 起支持 `RATE_LIMIT_BACKEND=sqlite` 持久滑动窗口后端：键按 API/MCP 各自命名空间隔离，同一数据库文件可被 API 与 MCP 容器共享，重启后窗口计数保留；`limit<=0`（全局或租户覆盖为 0）直接放行且不写数据库。SQLite busy 超时由 `RATE_LIMIT_BUSY_TIMEOUT_MS` 配置（默认 5000ms）；读写失败、数据库不可用或实例已关闭时失败关闭，HTTP 请求返回 503 / `code=1008` / `msg="rate limit unavailable"`，`/healthz` 标记 `rate_limit.healthy=false`（`status=degraded`），`/readyz` 返回 503，并累计 `ecommerce_compliance_rate_limit_store_errors_total`；429 拒绝累计 `ecommerce_compliance_rate_limit_rejections_total`。

### 5.3 审计摘要

`GET /api/v1/audit/summary?hours=24&tenant=acme`

- `hours`：1–168，默认 24，越界返回 1002
- `tenant`：`tenant` 角色只能看本租户，传其他值返回 403 / 1005；`admin` 可省略、传 `all` 看全部，或指定租户
- 审计日志为 JSONL（`AUDIT_LOG_PATH`），每次检测记录租户、`key_id`（sha256 前 8 位）、`transport`（`http` 或 `stdio`）、端点、风险等级、命中数、规则版本、耗时、文本摘要 `text_sha256`、哈希链字段 `seq`/`prev_hash`/`entry_hash` 等；**不记录原文与明文密钥**。可用 `X-Request-ID`（安全字符、≤64）关联请求
- 追加与统计通过同目录 `.lock` 旁路锁文件做跨进程串行，API 与 MCP 共用卷时不会写出断链；未配置 `AUDIT_HMAC_KEY` 时用 SHA-256，配置后改用 HMAC-SHA256（API 与 MCP 必须使用同一密钥）
- 轮转：设置 `AUDIT_MAX_BYTES`（默认 `0` 关闭）后，当前文件在写入前若将超过上限，则整体重命名为 `audit.jsonl.00000001`、`audit.jsonl.00000002`…（按序号升序）；下一条记录写入新的 `audit.jsonl` 并延续同一 `seq`/`prev_hash` 链。`summary` 会自动汇总全部归档段与当前文件（最近 `max_entries` 行）
- MCP 工具调用复用同一审计文件：端点记为 `mcp:check` / `mcp:batch` / `mcp:rules`；未带有效 key 时租户记为 `mcp-anonymous`、角色 `anonymous`。`MCP_AUTH_REQUIRED=1` 时缺失或错误 `X-API-Key` 在 HTTP 传输层（含 `/mcp` 握手前）即返回 401，工具调用层同样拒绝（审计 code 1004）；`MCP_RATE_LIMIT_PER_MINUTE` 启用后按 `mcp:tenant:<tenant>` 或 `mcp:ip:<client_ip>` 计数，超限拒绝（审计 code 1003）

响应示例：

```json
{
  "code": 0,
  "msg": "success",
  "data": {
    "enabled": true,
    "hours": 24,
    "scope": "acme",
    "total": 12,
    "by_risk_level": {"high": 3, "none": 9},
    "by_status_code": {"200": 12},
    "by_endpoint": {"check": 10, "batch": 2},
    "by_tenant": {"acme": 12},
    "avg_latency_ms": 1.234,
    "latest_ts": "2026-12-23T08:00:00.000Z"
  }
}
```

### 5.4 审计完整性校验

`GET /api/v1/audit/verify`

- 权限：启用鉴权时仅 `admin` 可调用，`tenant` 角色返回 403 / 1005；未启用鉴权时开放（与 `/metrics` 一致）；不占用租户限流配额。
- 校验范围：按序号升序校验全部归档段（`audit.jsonl.00000001`…）再校验当前 `audit.jsonl`，跨段延续同一 `seq`/`prev_hash`/`entry_hash` 链；可检出单条字段修改、删除行、删除中间归档段、首行截断与坏 JSON。
- 向后兼容：v0.5.1 及更早的旧记录没有 `seq`/`prev_hash`/`entry_hash`，计入 `legacy_entries` 不报错；新写入记录从 `seq=1`、`prev_hash=64 个 0` 开始建立新链。
- 链头锚点（v0.5.5，可选）：设置 `AUDIT_ANCHOR_PATH` 后，每次 `record()`（含轮转）完成时原子写入独立锚点文件 `{version, seq, head_hash, algorithm, updated_at, signature?}`；配置 `AUDIT_HMAC_KEY` 时 `signature` 为对除 `signature` 外字段的 HMAC-SHA256。`verify` 在链校验后对比当前最新链头：`anchor ahead of audit head`（尾部截断/当前文件被删）、`anchor behind audit head`（锚点落后）、`anchor head mismatch`（整链重写）、`anchor missing`、`anchor invalid JSON`、`anchor malformed`、`anchor algorithm mismatch`、`anchor signature invalid`/`missing`。`valid` 仅在链 `invalid_entries==0` 且 `anchor.valid` 不为 `false` 时为 `true`；未配置锚点时 `anchor.configured=false`、`anchor.valid=null`，不影响旧行为；全新空日志配置锚点但尚未写入时为 `empty` 不报错。
- 锚点历史链（v0.5.12，可选）：设置 `AUDIT_ANCHOR_HISTORY_PATH`（须同时配置 `AUDIT_ANCHOR_PATH`，且不能与审计日志或锚点同路径）后，每次写入锚点同时追加一条 JSONL 历史快照 `{version=1, history_seq, prev_hash, recorded_at, anchor（完整锚点对象，含签名/key_id/public_key）, entry_hash}`；`entry_hash` 对除 `entry_hash` 外的历史行字段按 canonical JSON 计算（有 `AUDIT_HMAC_KEY` 时 HMAC-SHA256，否则 SHA-256），首条 `prev_hash` 为 64 个 0。`verify` 完整扫描历史链：`history_seq` 从 1 连续、`prev_hash`/`entry_hash` 正确、相邻锚点 `seq` 连续、锚点 `algorithm` 一致，再将历史尾与当前锚点、审计链头对比：历史尾超过当前锚点报 `anchor rollback detected`（可检出审计日志与锚点一起回滚到旧的合法自洽快照），历史落后报 `anchor history behind anchor`，同 seq 不同链头报 `anchor history head mismatch`，其他字段不同报 `anchor history tail mismatch`，历史超过审计链头报 `anchor history ahead of audit head`；历史文件缺失/为空/坏 JSON/被篡改分别报 `anchor history missing`/`empty`/`invalid JSON at line N`/`entry_hash mismatch at line N` 等并使整体 `valid=false`。未配置时 `anchor_history` 为 `{configured:false, exists:false, valid:null, entries:0, first_seq:null, last_seq:null, head_hash:null, reason:"disabled"}`，不影响旧行为。
- 边界：无密钥哈希链不能阻止拥有写权限者重算整条链；高安全场景应配置 `AUDIT_HMAC_KEY`、限制审计卷写权限，并将 `AUDIT_ANCHOR_PATH`（及历史链 `AUDIT_ANCHOR_HISTORY_PATH`）指向与审计卷分离的目录/卷（或定期外送 `head_hash`）；若攻击者能同时改写审计日志、锚点与锚点历史，三者仍不构成外部信任根，应定期外送链头或使用外部时间戳。

响应示例：

```json
{
  "code": 0,
  "msg": "success",
  "data": {
    "enabled": true,
    "valid": true,
    "algorithm": "hmac-sha256",
    "checked_at": "2026-12-23T15:30:00.000Z",
    "checked_lines": 12,
    "chained_entries": 10,
    "legacy_entries": 2,
    "invalid_entries": 0,
    "first_seq": 1,
    "last_seq": 10,
    "head_hash": "…64位十六进制…",
    "max_bytes": 0,
    "segment_count": 2,
    "segments": [
      {"name": "audit.jsonl.00000001", "lines": 8, "chained_entries": 8, "legacy_entries": 0, "invalid_entries": 0},
      {"name": "audit.jsonl", "lines": 4, "chained_entries": 2, "legacy_entries": 2, "invalid_entries": 0}
    ],
    "anchor": {
      "configured": true,
      "exists": true,
      "valid": true,
      "seq": 10,
      "head_hash": "…64位十六进制…",
      "algorithm": "hmac-sha256",
      "updated_at": "2026-12-23T15:30:00.000Z",
      "reason": "ok"
    },
    "anchor_history": {
      "configured": true,
      "exists": true,
      "valid": true,
      "entries": 24,
      "first_seq": 1,
      "last_seq": 24,
      "head_hash": "…64位十六进制…",
      "reason": "ok"
    },
    "errors": []
  }
}
```

校验失败时 `valid=false`，`errors` 最多展示前 20 条形如 `{"segment": "audit.jsonl.00000001", "line": 3, "reason": "entry_hash mismatch"}` 的错误，`invalid_entries` 为实际错误总数；`segment_count`/`segments` 给出参与校验的归档段与当前文件概况，`max_bytes` 为当前 `AUDIT_MAX_BYTES` 配置。`anchor` 为锚点对比结果（未配置时 `configured=false`、`valid=null`、`reason="disabled"`），`anchor_history` 为锚点历史链评估结果（字段同上；未配置时 `configured=false`、`exists=false`、`valid=null`、`entries=0`、`first_seq=null`、`last_seq=null`、`head_hash=null`、`reason="disabled"`）；锚点/历史链级错误只体现在各自 `valid`/`reason`，不计入审计行 `invalid_entries`/`errors`，但任一 `valid=false` 都会使整体 `valid=false`。导出证据包 `manifest` 同步包含 `anchor_history`（v0.5.12 起）并受 manifest 签名保护。

### 5.5 审计明细检索

`GET /api/v1/audit/entries?hours=24&tenant=acme&endpoint=check&risk_level=high&status=200&request_id=req-1&offset=0&limit=50`

- 权限：与 `/api/v1/audit/summary` 一致——`tenant` 角色只能查看本租户（传其他 `tenant` 返回 403 / 1005），`admin` 可看全部或按 `tenant` 过滤；未启用鉴权时开放；不占用租户限流配额。
- 查询参数：`hours` 1–720（默认 24，越界 1002）；`tenant` 可选；`endpoint`（如 `check` / `batch` / `mcp:check`）；`risk_level`（`high` / `medium` / `low` / `none` / `unknown`）；`status`（HTTP 状态码 0–999）；`request_id`（≤64）；`offset` ≥0（默认 0）；`limit` 1–200（默认 50）。参数越界返回 1002。
- 行为：按写入顺序（跨全部归档段与当前文件）从新到旧返回，`total` 为符合条件总数，`has_more = offset + returned < total`；单条内容与 JSONL 审计记录一致（含 `seq`/`prev_hash`/`entry_hash`、`request_id`、`text_sha256` 等，不含原文与明文密钥）；`items` 最多保留当前页所需的最新窗口，避免大文件全量驻留内存。

响应示例：

```json
{
  "code": 0,
  "msg": "success",
  "data": {
    "enabled": true,
    "hours": 24,
    "scope": "acme",
    "total": 3,
    "offset": 1,
    "limit": 2,
    "returned": 2,
    "has_more": false,
    "items": [
      {"ts": "2026-12-24T08:00:02.000Z", "request_id": "req-2", "tenant": "acme", "endpoint": "check", "status": 200, "risk_level": "none", "seq": 2, "entry_hash": "…64位…"}
    ]
  }
}
```

### 5.6 审计证据包导出与离线验签

`GET /api/v1/audit/export`

- 权限：与 `/api/v1/audit/verify` 一致——多租户模式仅 `admin` 可调用，`tenant` 返回 403 / 1005；未启用鉴权时开放；不占用租户限流配额。
- 行为：在与 `verify` 相同的进程内/跨进程读锁内扫描全部归档段与当前文件，返回完整证据包，不修改审计文件，也不省略跨段链记录。
- `manifest` 字段：`version=1`、`generated_at`、`generated_by`（admin 租户名或 `anonymous`）、`enabled`、`algorithm`（`sha256` / `hmac-sha256`）、`first_seq`/`last_seq`/`head_hash`、`checked_lines`/`chained_entries`/`legacy_entries`/`invalid_entries`、`segment_count`、`segments`（每段含 `name`/`lines`/`size`/`sha256`/`chained_entries`/`legacy_entries`/`invalid_entries`）、`anchor`（同 `verify` 的锚点结果）、`anchor_history`（同 `verify` 的锚点历史评估结果）。配置 `AUDIT_SIGNING_PRIVATE_KEY_PATH` 或 `AUDIT_SIGNING_PRIVATE_KEY`（Ed25519）时，`manifest` 额外含 `signature_algorithm="ed25519"`、`key_id`、`public_key`（公钥原始 32 字节的 base64）与 `signature`（对除 `signature` 外 manifest 字段 canonical JSON 的 Ed25519 签名 base64）；否则配置 `AUDIT_HMAC_KEY` 时，`signature` 为 HMAC-SHA256；均未配置时为 `null`（旧 HMAC 包不新增 `signature_algorithm` 字段，`signature` 仍为 hex）。
- `anchor_evidence`（v0.5.13 起）：与 `manifest` 同一读锁内收集的锚点/锚点历史原始证据，供离线脚本独立重放：`{anchor_configured, anchor_exists, anchor（解析后的当前锚点对象或 null）, anchor_read_error, history_configured, history_exists, history（解析后的历史行数组或 null）, history_parse_error（坏 JSON 时为 `anchor history invalid JSON at line N`；否则 null）, history_read_error}`。仅包含公开字段（含签名/key_id/public_key），不包含私钥、HMAC 密钥或原文；旧证据包缺失该字段时离线校验保持兼容。
- `entries`：按写入顺序包含全部可解析的审计条目（含 v0.5.1 及更早无链字段的 legacy 记录）；格式与 JSONL 审计一致，不包含原文与明文密钥。坏 JSON 行不会进入 `entries`，但会使 manifest 的 `invalid_entries > 0`，离线校验会拒绝。
- 离线校验：`python scripts/verify_audit_bundle.py --bundle bundle.json --hmac-key "$AUDIT_HMAC_KEY"`（仅标准库；文件可为 API 响应包装或 `data` 内 bundle）或 `--public-key audit_signing_public.pem`（Ed25519 验签，需要 `cryptography`）。脚本校验 manifest 签名（`hmac-sha256` 需 `--hmac-key`，`ed25519` 需 `--public-key` 且要求 manifest 内 `public_key` 与外部公钥一致，不信任包内公钥）、逐条重算 `entry_hash`/`prev_hash`/`seq` 连续性、对比 manifest 的计数、首尾 seq、链头与分段行数；存在 `anchor_evidence` 时进一步离线重放锚点签名与锚点历史链（校验锚点 seq/chain head/签名/key_id 吊销/信任公钥，完整重放历史 `history_seq`/`prev_hash`/`entry_hash`/相邻锚点 seq 连续性，并对比当前锚点与审计链头），检出锚点或历史回滚、篡改与 manifest 摘要不一致；退出码 0=通过、1=校验失败、2=输入错误。`sha256` 未签名包只验证链与 manifest 一致性，不能防止有写权限者同时重写条目、锚点、历史与 manifest。
- 边界：`/api/v1/audit/export` 为全量 JSON（未分页/流式），大日志会占用与日志规模相当的内存与响应体；日志很大时改用 v0.5.17 的 `GET /api/v1/audit/export/stream` 流式导出，并配合轮转/外部归档。`anchor_evidence` 是导出时的文件快照，仍不能替代外部可信时间戳；Ed25519 签名包若链算法为 `hmac-sha256`，离线校验仍需同时提供 `--hmac-key` 才能重算条目与历史行哈希。

响应示例（节选）：

```json
{
  "code": 0,
  "msg": "success",
  "data": {
    "bundle_version": 1,
    "generated_at": "2026-12-24T08:00:00.000Z",
    "generated_by": "ops",
    "manifest": {
      "version": 1,
      "generated_at": "2026-12-24T08:00:00.000Z",
      "generated_by": "ops",
      "enabled": true,
      "algorithm": "hmac-sha256",
      "first_seq": 1,
      "last_seq": 10,
      "head_hash": "…64位…",
      "checked_lines": 12,
      "chained_entries": 10,
      "legacy_entries": 2,
      "invalid_entries": 0,
      "segment_count": 2,
      "segments": [
        {"name": "audit.jsonl", "lines": 12, "size": 5432, "sha256": "…64位…", "chained_entries": 10, "legacy_entries": 2, "invalid_entries": 0}
      ],
      "anchor": {"configured": true, "exists": true, "valid": true, "seq": 10, "head_hash": "…64位…", "algorithm": "hmac-sha256", "updated_at": "2026-12-24T08:00:00.000Z", "reason": "ok"},
      "signature": "…64位…"
    },
    "entries": [
      {"ts": "2026-12-23T08:00:00.000Z", "request_id": "legacy-1", "risk_level": "none"},
      {"ts": "2026-12-24T08:00:00.000Z", "request_id": "req-1", "seq": 1, "prev_hash": "…64位…", "entry_hash": "…64位…"}
    ]
  }
}
```

校验报告示例（脚本输出）：`valid`、`manifest_signature`（`valid`/`unsigned`/`invalid`/`missing_key`/`revoked`）、`key_revoked`、`revoked_key_count`、`checked_lines`/`chained_entries`/`legacy_entries`/`first_seq`/`last_seq`/`head_hash`、`anchor_check`（`provided`、`anchor_valid`/`anchor_reason`/`anchor_seq`/`anchor_head_hash`、`history_valid`/`history_reason`/`history_entries`/`history_first_seq`/`history_last_seq`/`history_head_hash`、`rollback_detected`）、`checkpoint_check`（未传 `--checkpoint` 时 `provided=false`；传入时见 5.14）、`errors`；传入 `--revocation-list` 时另含 `revocation_list_valid`、`revocation_list_version`、`revocation_list_expired`。

### 5.7 审计运行时状态与失败关闭

`GET /api/v1/audit/status`

- 权限：与 `/api/v1/audit/verify` 一致——多租户模式仅 `admin` 可调用，`tenant` 返回 403 / 1005；未启用鉴权时开放；不占用租户限流配额；不写审计、不扫描审计日志（仅可能按需 stat/读取配置的签名吊销列表文件）。
- 返回当前进程的审计运行时计数（`records_written`、`write_failures`、`anchor_writes`、`anchor_failures`、`consecutive_failures`）与配置概览（`enabled`、`configured`、`healthy`、`fail_closed`、`algorithm`、`hmac_configured`、`anchor_configured`、`anchor_history_configured`、`max_bytes`、`min_free_bytes`、`fsync_enabled`、`dir_fsync_enabled`、`retention_segments`、`retention_max_bytes`、`retention_max_age_seconds`、`retention_enabled`、`retention_over_age`、`retention_manifest_configured`、`retention_manifest_exists`、`retention_retained_bytes`、`retention_over_budget`、`retention_pruned_segments`、`retention_pruned_bytes`、`retention_error`、`disk_free_bytes`、`disk_low`、`startup_disk_checked`、`startup_disk_free_bytes`、`startup_disk_low`、`startup_retention_checked`、`startup_retention_checked_at`、`startup_retention_pruned_segments`、`startup_retention_pruned_bytes`、`startup_retention_manifest_updated`、`startup_retention_error`、`manual_retention_checked`、`manual_retention_checked_at`、`manual_retention_pruned_segments`、`manual_retention_pruned_bytes`、`manual_retention_manifest_updated`、`manual_retention_error`、`signature_algorithm`、`signing_configured`、`signing_key_id`、`trusted_public_key_count`、`trusted_key_ids`、`revoked_key_count`、`revoked_key_ids`、`revocation_list_configured`、`revocation_list_version`、`revocation_list_issued_at`、`revocation_list_next_update`、`revocation_list_sha256`、`revocation_list_authority_key_id`、`revocation_list_load_count`、`revocation_list_error`、`startup_verify_enabled`、`startup_verify_performed`、`startup_verify_valid`、`startup_verify_checked_at`、`startup_verify_checked_lines`、`startup_verify_segments`、`startup_verify_first_seq`、`startup_verify_last_seq`、`startup_verify_error`、`last_error`、`last_error_at`）。`algorithm` 仍为链算法（`sha256`/`hmac-sha256`）；`signature_algorithm` 为导出/锚点签名方式（`ed25519`/`hmac-sha256`/`none`），`signing_key_id` 为 Ed25519 `key_id`（未配置时为 `null`）；`revoked_key_ids` 为排序后的已吊销 `key_id` 列表（静态列表与签名吊销列表取并集，不含公钥/私钥内容）；`revocation_list_*` 描述最近一次成功加载的签名吊销列表（版本、签发/下次更新时间、原始文件 SHA-256、签发方 `authority_key_id`、加载次数；出错时 `revocation_list_error` 持久化且 `healthy=false`）。连续写入或锚点失败会置 `healthy=false` 并累加 `consecutive_failures`；下一次审计写入与锚点更新都成功后恢复 `healthy=true` 并清零 `consecutive_failures`，但 `last_error`/`last_error_at` 保留最近一次错误供排查。`last_error` 可能包含底层文件系统错误信息（如路径/权限），仅在 `admin` 可用或无鉴权模式暴露。
- `healthz` 新增精简 `audit` 字段 `{enabled, configured, healthy, fail_closed}`（不返回错误详情与路径）；当 `audit.healthy=false` 时 `status` 返回 `degraded`，否则 `ok`，HTTP 状态码仍为 200。
- `/metrics` 新增：`ecommerce_compliance_audit_enabled`、`ecommerce_compliance_audit_healthy`、`ecommerce_compliance_audit_fail_closed`、`ecommerce_compliance_audit_records_written_total`、`ecommerce_compliance_audit_write_failures_total`、`ecommerce_compliance_audit_anchor_writes_total`、`ecommerce_compliance_audit_anchor_failures_total`、`ecommerce_compliance_audit_consecutive_failures`、`ecommerce_compliance_audit_signing_configured`、`ecommerce_compliance_audit_trusted_public_keys`、`ecommerce_compliance_audit_revoked_keys`、`ecommerce_compliance_audit_revocation_list_configured`、`ecommerce_compliance_audit_revocation_list_version`（未配置为 0）、`ecommerce_compliance_audit_revocation_list_loads_total`、`ecommerce_compliance_audit_anchor_history_configured`、`ecommerce_compliance_audit_manual_retention_checked`、`ecommerce_compliance_audit_manual_retention_pruned_segments`、`ecommerce_compliance_audit_manual_retention_pruned_bytes`、`ecommerce_compliance_audit_manual_retention_manifest_updated`（未配置为 0）。计数为单进程内存值，重启归零。
- 启动期审计链预检（v0.11.0）：`AUDIT_VERIFY_ON_START` 默认 `1`，API/MCP 在开始服务前调用 `verify()` 扫描全部归档段与当前文件，并复用锚点、锚点历史、CRL 与签名配置校验；通过后在启动日志记录 `checked_lines`/`segments`/`first_seq`/`last_seq`。发现 `entry_hash mismatch`、`chain does not start at seq 1`、`seq gap`、`prev_hash mismatch`、`invalid JSON`、锚点或锚点历史不一致、文件不可读或错误 `AUDIT_HMAC_KEY` 时，抛出 `AuditStartupVerificationError`（`RuntimeError` 子类，消息含前 3 条脱敏错误、`invalid_entries` 与 `checked_lines`），Uvicorn/MCP 启动失败并退出，不会在损坏或被篡改的历史上继续追加；`/api/v1/audit/status` 保留启动时快照字段 `startup_verify_enabled`/`startup_verify_performed`/`startup_verify_valid`/`startup_verify_checked_at`/`startup_verify_checked_lines`/`startup_verify_segments`/`startup_verify_first_seq`/`startup_verify_last_seq`/`startup_verify_error`（不随运行期新增记录改变；未配置 `AUDIT_LOG_PATH` 或关闭预检时 `performed=false`、`valid=null`）。`/metrics` 新增 `ecommerce_compliance_audit_startup_verify_enabled` 与 `ecommerce_compliance_audit_startup_verify_valid`（启用且预检通过为 1，否则 0）。`APP_ENV=production/prod` 校验要求 `AUDIT_VERIFY_ON_START=1`（关闭时报 `AUDIT_VERIFY_ON_START must be 1` 并拒绝启动）；开发排障可显式设 `0` 跳过，此时 `/audit/verify` 仍可手工校验。边界：预检需要全量顺序读取历史日志，启动/重启时间随历史总量增长；`AUDIT_VERIFY_ON_START=0` 仅适用于明确承担风险的非生产排障。
- 审计存储空间保护（v0.12.0）：`AUDIT_MIN_FREE_BYTES` 默认为 `67108864` 字节（64 MiB，`0` 关闭；`APP_ENV=production/prod` 校验要求大于 `0`，否则报 `AUDIT_MIN_FREE_BYTES must be greater than 0` 拒绝启动）。API lifespan 与 MCP `_initialize_runtime()` 在 `run_startup_verification()` 之后调用 `run_startup_storage_check()`：通过 `shutil.disk_usage(AUDIT_LOG_PATH.parent)` 获取剩余空间，低于阈值或无法读取时抛出 `AuditStorageSpaceError`（`RuntimeError` 子类，消息只含剩余字节数与阈值，不暴露绝对路径）拒绝启动；`/api/v1/audit/status` 的启动快照新增 `startup_disk_checked`/`startup_disk_free_bytes`/`startup_disk_low`。运行期每次 `_record_locked` 追加前重新读取剩余空间并要求 `disk_free_bytes >= min_free_bytes + 本条记录字节数`，不足或读取失败时拒绝写入（不轮转归档段、不写半行、不更新锚点）并调用 `_note_failure` 增加 `write_failures`/`consecutive_failures`、记录 `last_error`；`AUDIT_FAIL_CLOSED=1` 时 REST 检测响应返回 HTTP 503 / code `1006`（`msg="audit unavailable"`）、MCP 工具报 `audit unavailable`，`/healthz` 的 `audit.healthy=false`（`status="degraded"`）、`/readyz` 返回 503；空间恢复后的下一次成功写入清零 `consecutive_failures` 并恢复健康（`write_failures` 保留累计值）。`/api/v1/audit/status` 同时暴露实时 `min_free_bytes`/`disk_free_bytes`/`disk_low`；`/metrics` 新增 `ecommerce_compliance_audit_disk_free_bytes`、`ecommerce_compliance_audit_disk_min_free_bytes` 与 `ecommerce_compliance_audit_disk_low`（低磁盘或无法读取剩余空间时为 1）。`/healthz` 的 `audit` 字段集合保持 `{enabled, configured, healthy, fail_closed}` 不变。边界：剩余空间为文件系统级别检查，不控制其他进程占用；预留阈值只保护审计写入，不替代磁盘容量监控与告警；设置为 `0` 仅适用于开发环境，生产配置校验会拒绝。
- 运行时审计保留对账（v0.19.0）：新增 `AuditLog.reconcile_retention()` 与管理端 `POST /api/v1/audit/retention/reconcile`（无请求体；多租户仅 `admin`，`tenant` 返回 403/1005；不写审计记录、不占租户限流配额）。按当前进程保留配置（`AUDIT_RETENTION_SEGMENTS`/`AUDIT_RETENTION_MAX_BYTES`/`AUDIT_RETENTION_MAX_AGE_SECONDS`）立即执行一次 `_reconcile_retention_locked()`：写入/升级签名保留清单（含 `policy_segments`、`policy_max_bytes`、`policy_max_age_seconds` 等字段）并裁剪超限归档段与未登记残留孤儿段；返回 `checked_at`/`available`/`reason`/`current_policy`/`changed`/`manifest_updated`/`pruned_segments`/`pruned_bytes`/`pruned_segment_names`（对账前计划中的待清理段）/`before_plan`/`after_plan`（完整 `retention_plan()` 结构）。无变更时幂等且不重写清单（字节与 mtime 不变）；审计路径未配置时返回 `available=false`/`reason="audit path not configured"` 且 `before_plan`/`after_plan` 为 `null`、不改手动统计。保留清单无效、配置非法、审计未启用或对账失败时记录 `manual_retention_error` 并抛出 `AuditRetentionError`，接口返回 HTTP 503 / code `1010`，`/healthz` 降级、`/readyz` 返回 503，下一次成功对账自动恢复健康。`/api/v1/audit/status` 新增 `manual_retention_checked`/`manual_retention_checked_at`/`manual_retention_pruned_segments`/`manual_retention_pruned_bytes`/`manual_retention_manifest_updated`/`manual_retention_error`；`/metrics` 新增 `ecommerce_compliance_audit_manual_retention_checked`、`ecommerce_compliance_audit_manual_retention_pruned_segments`、`ecommerce_compliance_audit_manual_retention_pruned_bytes`、`ecommerce_compliance_audit_manual_retention_manifest_updated`。检测规则、REST/MCP 业务字段与审计链哈希格式保持不变。
- 审计归档保留段数策略签名绑定与只读保留计划预览（v0.18.0）：签名保留清单新增 `policy_segments`（非负整数，随清单签名），与 `policy_max_bytes`/`retained_bytes`/`policy_max_age_seconds` 一起绑定完整保留策略；旧 v0.15/v0.16/v0.17 清单缺少该字段时保持合法兼容，并在下一次轮转/对账/启动自动升级写入；字段类型非法报 `retention manifest segment fields malformed` 并失败关闭。`retention_plan()` 基于与轮转/启动收敛相同的保留段选择逻辑，提供只读 dry-run 预览且不写清单、不删除归档段、不改清理计数；返回 `available`/`reason`/`current_policy`/`policy`/`overrides`/`audit_max_bytes`/`manifest_exists`/`manifest_valid`/`manifest_reason`/`manifest_update_required`/`manifest_changed_fields`/`disk_segments`/`active_segments`/`keep_segments`/`prune_segments`/`retained_bytes`/`prune_bytes`/`current_retained_bytes`/`retained_from_seq`/`retained_from_prev_hash`/`over_budget`/`over_age`。新增管理端 `GET /api/v1/audit/retention/plan`（多租户仅 `admin`，`tenant` 返回 403/1005；不占租户限流配额、不写审计），可选查询参数 `segments`/`max_bytes`/`max_age_seconds`（非负整数）预览候选策略；候选策略复用配置约束（`max_bytes>0` 需 `AUDIT_MAX_BYTES>0` 且 `>= AUDIT_MAX_BYTES`，`max_age_seconds>0` 需 `AUDIT_MAX_BYTES>0`），非法返回 code `1002`（HTTP 200）。`verify`、证据包导出与 `verify_audit_bundle.py` 离线全量/流式校验交叉校验 `policy_segments` 与 `manifest_policy_segments`。检测规则、REST/MCP 业务字段与审计链哈希格式保持不变。
- 审计归档保留年龄上限与启动期即时收敛（v0.17.0）：新增 `AUDIT_RETENTION_MAX_AGE_SECONDS`（非负整数秒，默认 `0` 关闭；`>0` 时要求 `AUDIT_MAX_BYTES>0`，否则 `retention_error` 并在 `APP_ENV=production` 拒绝启动）。轮转、对账或启动时在 `AUDIT_RETENTION_SEGMENTS` 段数上限与 `AUDIT_RETENTION_MAX_BYTES` 字节预算裁剪后，按归档段 mtime 从最旧段裁剪超过年龄上限的段，始终保留最新 1 个归档段；最新归档段仍超过年龄上限时保留并在状态标记 `retention_over_age=true`。签名保留清单新增 `policy_max_age_seconds`（非负整数，随清单签名）；旧 v0.15/v0.16 清单缺少该字段时保持兼容，并在下一次轮转/对账/启动自动升级写入；该字段格式非法报 `retention manifest age fields malformed` 并失败关闭。API 与 MCP 在启动预检与存储空间检查后调用 `run_startup_retention()` 即时收敛当前保留策略：按当前段数、字节预算与年龄上限裁剪旧归档段并更新签名清单；启动期对账/裁剪失败抛出 `AuditRetentionError` 拒绝启动。启动统计写入 `startup_retention_checked`/`startup_retention_checked_at`/`startup_retention_pruned_segments`/`startup_retention_pruned_bytes`/`startup_retention_manifest_updated`/`startup_retention_error`；`/api/v1/audit/status` 新增 `retention_max_age_seconds`/`retention_over_age` 与上述 `startup_retention_*` 字段，`/metrics` 新增 `ecommerce_compliance_audit_retention_max_age_seconds`、`ecommerce_compliance_audit_retention_over_age`、`ecommerce_compliance_audit_startup_retention_checked`、`ecommerce_compliance_audit_startup_retention_pruned_segments`、`ecommerce_compliance_audit_startup_retention_pruned_bytes`、`ecommerce_compliance_audit_startup_retention_manifest_updated`；API 启动日志记录 `audit_retention_max_age_seconds`。`verify`、`summary`、`query`、证据包导出与 `verify_audit_bundle.py` 离线全量/流式校验兼容 `policy_max_age_seconds` 并交叉校验 manifest 与 `retention_manifest` 证据。检测规则、REST/MCP 业务字段与审计链哈希格式保持不变。
- 审计归档保留字节预算与清单字节绑定（v0.16.0）：新增 `AUDIT_RETENTION_MAX_BYTES`（非负整数，默认 `0` 关闭；要求 `AUDIT_MAX_BYTES>0` 且预算 `>=` `AUDIT_MAX_BYTES`，否则 `retention_error` 并在 `APP_ENV=production` 拒绝启动）。轮转或对账时先按 `AUDIT_RETENTION_SEGMENTS` 段数上限裁剪，再按总字节预算从最旧归档段裁剪，仅保留最新且总字节不超过预算的连续归档段（至少保留最新 1 个归档段；最新单段超过预算时保留并在状态标记 `retention_over_budget=true`）。签名保留清单新增 `policy_max_bytes` 与 `retained_bytes`（活动归档段总字节数，随清单签名）；校验时核对活动归档段实际字节数，不一致报 `retention active segments size mismatch` 并失败关闭；旧 v0.15 清单无新字段时保持兼容，下一次轮转/对账自动升级写入。`verify`、`summary`、`query`、证据包导出与 `verify_audit_bundle.py` 离线全量/流式校验兼容新字段并交叉校验；`/api/v1/audit/status` 新增 `retention_max_bytes`/`retention_retained_bytes`/`retention_over_budget`/`retention_pruned_bytes`，`/metrics` 新增 `ecommerce_compliance_audit_retention_max_bytes`、`ecommerce_compliance_audit_retention_retained_bytes`、`ecommerce_compliance_audit_retention_over_budget`、`ecommerce_compliance_audit_retention_pruned_bytes_total`；API 启动日志记录 `audit_retention_max_bytes`。检测规则、REST/MCP 业务字段与审计链哈希格式保持不变。
- 审计归档保留策略与签名保留清单（v0.15.0）：新增 `AUDIT_RETENTION_SEGMENTS`（非负整数，默认 `0` 关闭；设为 `N>0` 时轮转后仅保留最新 `N` 个归档段，不含当前活动文件）。发生裁剪或首次启用保留策略时，先原子写入侧车签名保留清单 `<审计日志路径>.retention.json`（`version`、`algorithm`、`retained_from_seq`、`retained_from_prev_hash`、`active_segments`、`updated_at` 及与锚点一致的 HMAC/Ed25519 签名字段；临时文件 + `fsync` + `os.replace` + 目录 `fsync`），再删除被裁剪的最旧归档段并 `fsync` 审计父目录；清单写入/裁剪失败或残留崩溃段时下一次写入自动对账收敛或失败关闭，被篡改的清单、缺失活动段与保留基线不一致均拒绝校验/写入。`verify`、`summary`、`query`、证据包导出与 `verify_audit_bundle.py` 离线全量/流式校验均改为按清单 `active_segments` 与 `retained_from_seq`/`retained_from_prev_hash` 基线校验；保留清单自身签名同时进入证据包 `anchor_evidence` 交叉验证（缺清单/字段不一致/验签失败/已吊销密钥均拒绝）。`/api/v1/audit/status` 新增 `retention_segments`/`retention_enabled`/`retention_manifest_configured`/`retention_manifest_exists`/`retention_pruned_segments`/`retention_error`，`/metrics` 新增 `ecommerce_compliance_audit_retention_segments` 与 `ecommerce_compliance_audit_retention_pruned_segments_total`；API 启动日志记录 `audit_retention_segments`/`audit_retention_manifest`；保留清单路径不得与 `AUDIT_ANCHOR_PATH` 或 `AUDIT_ANCHOR_HISTORY_PATH` 冲突（冲突及 `retention_error` 在 `APP_ENV=production` 启动校验中拒绝启动）。裁剪后审计链合法起点为清单基线（`first_seq` 可能大于 1）；裁剪前已导出的旧检查点因 `first_seq`/`checked_lines` 变化需重新采集，未提供保留清单的旧证据包/旧日志保持原校验行为。
- 审计目录项落盘耐久（v0.14.0）：不新增环境变量，由 `AUDIT_FSYNC` 控制。POSIX 平台下 `AUDIT_FSYNC=1` 时：审计追加完成文件 `fsync` 后对审计父目录执行 `fsync`，审计轮转 `self.path.replace(...)` 后对审计父目录执行 `fsync`；锚点临时文件 `os.replace` 后对锚点父目录执行 `fsync`；锚点历史追加并文件 `fsync` 后对历史父目录执行 `fsync`。审计追加父目录 `fsync` 失败时异常包装为 `audit directory fsync failed: ...`，复用回滚逻辑截回追加前长度、不更新锚点、不消耗序号并计入 `write_failures`；轮转后目录 `fsync` 失败同样计入 `write_failures`，已归档段保留、下一条记录在新当前文件继续；锚点父目录失败包装为 `audit anchor directory fsync failed: ...` 并计入 `anchor_failures`（锚点替换已可见，仍尽力追加对应锚点历史条目以避免后续成功写入造成 anchor seq 跳号，但本次仍返回失败）；锚点历史父目录失败包装为 `anchor history directory fsync failed: ...`，记录已追加锚点已替换、按 `anchor history write failed: ...` 计入 `anchor_failures`，恢复后下一条锚点历史自动补写。以上失败在 `AUDIT_FAIL_CLOSED=1` 时均使 REST 返回 503 / code `1006`、`/healthz` 降级、`/readyz` 返回 503，恢复后下一次成功写入清零 `consecutive_failures`。`/api/v1/audit/status` 新增 `dir_fsync_enabled`（`AUDIT_FSYNC=1` 且非 Windows 时为 `true`），`/metrics` 新增 `ecommerce_compliance_audit_dir_fsync_enabled`；启动存储检查日志与 API 启动日志追加 `dir_fsync_enabled`/`audit_dir_fsync`。Windows 开发环境跳过目录 `fsync`（`dir_fsync_enabled=false`）。边界：目录 `fsync` 依赖文件系统与底层存储正确实现目录项持久化，仅覆盖本机文件系统的目录项，不替代跨主机复制或外部锚定。
- 审计写入落盘耐久（v0.13.0）：`AUDIT_FSYNC` 默认 `1`（开启；`0` 关闭，仅开发环境；`APP_ENV=production/prod` 校验要求为 `1`，否则报 `AUDIT_FSYNC must be 1` 拒绝启动）。`_record_locked` 在轮转判断与追加前记录当前文件长度，每条审计记录写入后执行 `handle.flush()` + `os.fsync(handle.fileno())`，仅在 `fsync` 成功后调用 `_write_anchor` 更新锚点与锚点历史。`os.fsync` 失败时异常包装为 `audit fsync failed: ...`，尽力将当前审计文件截回追加前长度（不留下未同步记录、不更新锚点、不消耗序号），外层按写入失败调用 `_note_failure` 增加 `write_failures`/`consecutive_failures` 并记录 `last_error`；`AUDIT_FAIL_CLOSED=1` 时 REST 检测响应返回 HTTP 503 / code `1006`（`msg="audit unavailable"`）、MCP 工具报 `audit unavailable`，`/healthz` 的 `audit.healthy=false`（`status="degraded"`）、`/readyz` 返回 503；恢复后下一次成功写入清零 `consecutive_failures` 并恢复健康（`write_failures` 保留累计值）。`/api/v1/audit/status` 新增 `fsync_enabled`（布尔值）；`/metrics` 新增 `ecommerce_compliance_audit_fsync_enabled`（开启为 1，关闭为 0）；启动存储检查日志追加 `fsync_enabled`，API 启动日志记录 `audit_fsync`。`/healthz` 的 `audit` 字段集合保持 `{enabled, configured, healthy, fail_closed}` 不变。边界：`fsync` 依赖底层存储正确实现持久化语义，写入延迟随存储设备变化；关闭 `AUDIT_FSYNC` 会恢复为仅进程关闭时刷新的页缓存写入模式，不提供断电持久性保证，仅适用于开发或临时排障。
- 失败关闭（v0.5.7，可选）：`AUDIT_FAIL_CLOSED=1` 时，若审计记录追加失败或链头锚点更新失败，单条/批量检测成功响应改为 HTTP 503 / code `1006`（`msg="audit unavailable"`），MCP 工具成功调用抛出 `RuntimeError: audit unavailable`；默认 `0` 仅记录失败计数并在 `/healthz` 标 `degraded`，不阻断检测。失败关闭只拦截“成功结果”，输入校验错误等已有错误响应保持原样；配置 `AUDIT_FAIL_CLOSED=1` 但未配置 `AUDIT_LOG_PATH` 时同样拒绝成功结果（`/audit/status` 会提示配置缺失）。
- 边界：锚点失败发生在审计行已追加之后，失败关闭模式下客户端可能收到 503 但审计中已留下本次记录，重试会产生新记录（可用 `request_id` 关联）；`records_written` 等计数只覆盖当前进程生命周期，不跨重启累计，也不包含读路径的 `verify`/`summary`/`query` 错误计数。

响应示例：

```json
{
  "code": 0,
  "msg": "success",
  "data": {
    "enabled": true,
    "configured": true,
    "healthy": true,
    "fail_closed": false,
    "algorithm": "hmac-sha256",
    "hmac_configured": true,
    "anchor_configured": true,
    "anchor_history_configured": false,
    "trusted_public_key_count": 0,
    "trusted_key_ids": [],
    "revoked_key_count": 0,
    "revoked_key_ids": [],
    "revocation_list_configured": false,
    "revocation_list_version": null,
    "revocation_list_issued_at": null,
    "revocation_list_next_update": null,
    "revocation_list_sha256": null,
    "revocation_list_authority_key_id": null,
    "revocation_list_load_count": 0,
    "revocation_list_error": null,
    "max_bytes": 10485760,
    "records_written": 42,
    "write_failures": 0,
    "anchor_writes": 42,
    "anchor_failures": 0,
    "consecutive_failures": 0,
    "last_error": null,
    "last_error_at": null
  }
}
```

### 5.8 Ed25519 非对称签名与离线公钥验签

- 配置：`AUDIT_SIGNING_PRIVATE_KEY_PATH`（推荐只读挂载 secret 文件）或 `AUDIT_SIGNING_PRIVATE_KEY`（内联 PEM，支持字面 `\n` 与 base64(PEM)）；`AUDIT_SIGNING_KEY_ID` 可选，默认 `ed25519:<公钥 SHA-256 前 16 位>`。私钥仅接受 Ed25519（RSA/其它算法会被判配置错误）。密钥对可用 `python scripts/generate_audit_signing_key.py --out-dir ./secrets` 生成（不打印私钥）。
- `manifest`：配置 Ed25519 后 `algorithm` 仍为链算法（`sha256` 或 `hmac-sha256`），另增 `signature_algorithm="ed25519"`、`key_id`、`public_key`（base64 原始 32 字节公钥）、`signature`（base64 64 字节签名，对除 `signature` 外 manifest 的 canonical JSON 签名）。私钥不会出现在任何接口/导出/状态/指标中。
- 链头锚点（`AUDIT_ANCHOR_PATH`）：配置 Ed25519 后锚点新增 `signature_algorithm="ed25519"`、`key_id`、`public_key`（v0.5.9 起）、`signature`，`verify`/`export` 的 `anchor` 评估会校验算法、`key_id`、`public_key` 与签名；锚点带 Ed25519 签名而当前进程无签名密钥时判 `anchor signing key unavailable`（不降级接受）。
- 离线验签：`python scripts/verify_audit_bundle.py --bundle bundle.json --public-key audit_signing_public.pem`；`--public-key` 支持 PEM 或 base64 原始公钥，缺失时 `manifest_signature="missing_key"` 并失败，公钥与 manifest 不一致报 `manifest public_key mismatch`。报告新增 `signature_algorithm`、`key_id` 与 `trusted_key_count`。Ed25519 验签依赖 `cryptography`（已在 `requirements.txt`）。若同时配置了 `AUDIT_HMAC_KEY`，链条目哈希仍为 `hmac-sha256`，离线校验必须同时提供 `--hmac-key`（只凭公钥无法重算 HMAC 条目哈希）；需要外部仅凭公钥独立验签时应保持 `AUDIT_HMAC_KEY` 为空（链算法 `sha256`，manifest/锚点由 Ed25519 保护）。
- 失败语义：配置了签名但私钥缺失/非法/非 Ed25519 时，审计实例标 `healthy=false`、`signing_configured=false`，并拒绝写入无签名新记录（`record()` 失败）；此时导出 `signature_algorithm="ed25519"` 且 `signature=null`，不静默降级为无签名包，离线校验判失败。`AUDIT_FAIL_CLOSED=1` 时 REST 返回 503 / 1006，MCP 抛 `audit unavailable`。
- 兼容性：未配置 Ed25519 时旧 HMAC manifest/锚点与未签名包行为完全不变；`/audit/status` 与 `/metrics` 新增 `signature_algorithm`/`signing_configured`/`signing_key_id` 与 `ecommerce_compliance_audit_signing_configured`。

### 5.9 Ed25519 签名密钥轮换与多公钥信任库

- 轮换模型：将 `AUDIT_SIGNING_PRIVATE_KEY_PATH` / `AUDIT_SIGNING_PRIVATE_KEY` 替换为新私钥（`key_id` 随之变化），旧公钥加入信任库 `AUDIT_SIGNING_TRUSTED_PUBLIC_KEYS` 或 `AUDIT_SIGNING_TRUSTED_PUBLIC_KEYS_PATH`。新写入的审计记录与锚点立即由新私钥签名；轮换窗口内尚未覆盖的旧锚点在 `GET /api/v1/audit/verify` 中按信任库旧公钥校验，不再报 `anchor signing key mismatch`。
- 信任库格式：JSON 数组（元素可为 PEM/base64 原始 32 字节公钥字符串，或 `{"key_id": "...", "public_key": "..."}` 对象）、单个 JSON 对象/字符串，或裸 PEM；`_PATH` 优先于内联。`key_id` 可选，省略时默认 `ed25519:<公钥 SHA-256 前 16 位>`；与当前签名公钥相同的条目自动跳过、不计数；同 `key_id` 重复相同公钥幂等。
- 锚点：`signature_algorithm="ed25519"` 的锚点自 v0.5.9 起携带 `public_key`（base64 原始 32 字节）并纳入签名。校验顺序：按 `key_id` 选择当前公钥或信任库旧公钥 → 若锚点带 `public_key` 且与所选公钥不一致报 `anchor public key mismatch` → Ed25519 验签失败报 `anchor signature invalid`。旧 v0.5.8 锚点没有 `public_key` 字段，仍按 `key_id` 对应公钥正常验签。
- 离线多公钥：`verify_audit_bundle.py` 的 `--public-key` 可重复指定多个公钥，新增 `--public-key-dir DIR` 读取目录内全部非隐藏普通文件（与 `--public-key` 可同时使用）。离线校验按 manifest 的 `public_key` 匹配任一可信公钥；报告新增 `trusted_key_count`。显式提供的任一公钥畸形时失败关闭（`manifest_signature="invalid"` + `invalid ed25519 public key`），不静默跳过；未提供任何公钥仍为 `missing_key`；旧/新私钥签发的证据包可用同一信任集合验证。
- 状态与指标：`/audit/status` 新增 `trusted_public_key_count` 与 `trusted_key_ids`（排序后的可信旧密钥 ID 列表，不含公钥/私钥内容）；`/metrics` 新增 `ecommerce_compliance_audit_trusted_public_keys` gauge。
- 失败语义：信任库文件缺失、非 JSON/非字符串条目、RSA 公钥、畸形公钥、非法 `key_id`、同 `key_id` 不同公钥、与当前签名 `key_id` 冲突，均视为配置错误：`healthy=false`、`last_error` 以 `invalid audit trusted public keys:` 开头、`record()` 拒绝写入并累加 `write_failures`（`AUDIT_FAIL_CLOSED=1` 时 REST 503 / 1006、MCP `audit unavailable`）。信任库错误不会静默忽略，也不会退化为只信任当前密钥。
- 边界：信任库只用于服务端校验锚点（当前进程不重写历史证据包）；历史导出包仍由 `verify_audit_bundle.py --public-key ... --public-key-dir ...` 独立离线验证；私钥轮换后如需验证旧包，离线端需保留旧公钥。

### 5.10 Ed25519 签名密钥吊销与离线吊销校验

- 配置：`AUDIT_SIGNING_REVOKED_KEY_IDS` 指定已吊销的签名 `key_id` 列表，支持 JSON 字符串数组（如 `["ed25519:..."]`）、单个 JSON 字符串、裸字符串或逗号分隔字符串；每项需匹配 `[A-Za-z0-9._:-]{1,128}`，重复项去重，`/audit/status` 按字典序返回。
- 服务端锚点校验：`GET /api/v1/audit/verify` 与 `GET /api/v1/audit/export` 的 `anchor` 评估在 Ed25519 分支最前检查 `anchor.key_id` 是否在吊销列表中；命中时 `valid=false`、`reason="anchor signing key revoked"`，即使该旧公钥仍在信任库中也不再接受其签名。
- 当前密钥被吊销：若当前 `signing_key_id` 出现在吊销列表中，服务启动后停止签名（`signing_configured=false`、`signing_key_id=null`），审计标 `healthy=false`，`last_error` 以 `invalid audit revoked key ids:` 开头并说明当前签名密钥被吊销；`record()` 拒绝写入并累加 `write_failures`，导出保持 `signature_algorithm="ed25519"` 且 `signature=null`（不静默降级为未签名包）。
- 配置错误与失败关闭：吊销列表不是字符串数组/字符串（如数字、对象、数组含非字符串）或含非法 `key_id` 时，同样视为配置错误：`healthy=false`、`last_error` 以 `invalid audit revoked key ids:` 开头、`record()` 拒绝写入；`AUDIT_FAIL_CLOSED=1` 时 REST 返回 503 / 1006、MCP 抛 `audit unavailable`。
- 状态与指标：`/audit/status` 新增 `revoked_key_count` 与 `revoked_key_ids`；`/metrics` 新增 `ecommerce_compliance_audit_revoked_keys` gauge。
- 离线吊销校验：`verify_audit_bundle.py` 新增 `--revoked-key-id`（可重复或逗号分隔，非法值退出码 2）；`verify_bundle(..., revoked_key_ids=...)` 同步支持。命中的 Ed25519 manifest 直接判定 `manifest_signature="revoked"`、`key_revoked=true`、`valid=false`，错误含 `manifest key revoked: <key_id>`，且该检查先于公钥匹配；报告新增 `revoked_key_count`、`key_revoked`。未命中时行为与 v0.5.9 多公钥/目录验签一致；HMAC/未签名包不受影响。
- 边界：吊销列表为静态配置，需重启进程生效；运行期更新请改用 v0.5.11 的签名吊销列表（5.11 节），静态列表继续作为并集的一部分；服务端仍不重写历史证据包。

### 5.11 Ed25519 签名吊销列表（CRL）热加载与离线校验

- 列表格式（v1）：JSON 对象含 `version=1`（格式版本）、`crl_version`（单调递增正整数）、`issued_at` / `next_update`（ISO-8601 UTC，`next_update > issued_at`）、`authority_key_id`（可选，若提供须等于签发公钥派生的 `ed25519:<公钥 SHA-256 前 16 位>`）、`revoked_key_ids`（字符串数组，每项匹配 `[A-Za-z0-9._:-]{1,128}`）、`signature_algorithm="ed25519"` 与 `signature`（base64 64 字节签名，对除 `signature` 外全字段的 canonical JSON `sort_keys=True, separators=(",",":")` 验签）。
- 配置：`AUDIT_SIGNING_REVOCATION_LIST_PATH` 指定 CRL 文件；必须同时通过 `AUDIT_SIGNING_REVOCATION_PUBLIC_KEY` 或 `AUDIT_SIGNING_REVOCATION_PUBLIC_KEY_PATH`（优先于内联）提供签发方 Ed25519 公钥，缺失/非法公钥判配置错误（`invalid audit revocation list: ...`、`healthy=false`、拒写）。静态 `AUDIT_SIGNING_REVOKED_KEY_IDS` 与 CRL 的 `revoked_key_ids` 取并集，作为 `revoked_key_ids` 与锚点/当前密钥吊销判断依据。
- 热加载：`status()`、`health()`、`record()` 与锚点校验/取证前按文件 stat 签名 `(mtime_ns, size, ctime_ns, inode)` 检测变更，变化时读取/验签/原子切换；同版本同内容只更新 stat、不重复计数；`revocation_list_load_count` 在初始成功加载为 1，每次更高版本成功加载递增。每次检查（即使文件未变）都校验 `now > next_update`，过期即 `invalid audit revocation list: revocation list expired at <next_update>` 并失败关闭。
- 防回滚与防冲突：已加载 `crl_version=N` 后，新文件版本更低报 `invalid audit revocation list: revocation list version rollback: M < N`，同版本但原始字节 SHA-256 不同报 `invalid audit revocation list: revocation list version conflict: crl_version N already loaded with different content`；均保留上次有效版本/吊销集合与错误状态（`healthy=false`、`record()` 拒写、REST 503/1006 若开启失败关闭），更高版本可成功恢复。验签失败、坏 JSON、字段非法、文件缺失同理保留上次有效状态并失败关闭。
- 当前签名密钥被 CRL 吊销：保留原始加载私钥但按并集判定为不可用（`signing_configured=false`、`signing_key_id=null`），`revocation_list_error="invalid audit revocation list: current signing key_id is revoked: <key_id>"`、`last_error` 记录 `audit signing key revoked: <key_id>`；`record()` 拒绝写入并累加 `write_failures`，导出保持 `signature_algorithm="ed25519"` 且 `signature=null`。签发方发布更高版本且不再吊销该密钥后签名能力恢复，但需先成功写入一条记录清零 `consecutive_failures` 才恢复 `healthy=true`。
- 锚点校验：CRL 中密钥与静态吊销同样使旧锚点报 `anchor signing key revoked`（即使公钥仍在信任库）；CRL 配置/解析/验签/过期错误（非“当前密钥被吊销”）时，启用锚点的 `verify`/`export` 返回 `anchor.valid=false`、`anchor.reason="revocation list invalid"`。当前密钥吊销错误下仍按具体 `anchor signing key revoked` 呈现。
- 状态与指标：`/audit/status` 新增 `revocation_list_configured`、`revocation_list_version`、`revocation_list_issued_at`、`revocation_list_next_update`、`revocation_list_sha256`、`revocation_list_authority_key_id`、`revocation_list_load_count`、`revocation_list_error`；`/metrics` 新增 `ecommerce_compliance_audit_revocation_list_configured`、`ecommerce_compliance_audit_revocation_list_version`（未配置 0）、`ecommerce_compliance_audit_revocation_list_loads_total`。
- 生成与离线校验：`python scripts/sign_revocation_list.py --private-key issuer_private.pem --crl-version 5 --revoked-key-id ed25519:... --out crl.json`（默认 `issued_at=now UTC`、`next_update=issued+7d`，可显式指定；输出原子写文件或不带 `--out` 打印 JSON；不打印私钥）。离线 `verify_audit_bundle.py --bundle bundle.json --hmac-key ... --public-key ... --revocation-list crl.json --revocation-public-key issuer_public.pem`：有效 CRL 的吊销 ID 与其 `--revoked-key-id` 取并集并更新 `revoked_key_count`；过期 CRL 仍合并 ID 但 `revocation_list_valid=false`、`revocation_list_expired=true` 且校验失败；签名/字段/缺公钥错误为 `invalid revocation list: ...`；缺 `--revocation-public-key` 退出码 2，列表 JSON 无法读取退出码 2，报告内 `revocation_list_valid`/`revocation_list_version`/`revocation_list_expired` 记录结果；坏签名/过期在报告内失败并退出码 1。
- 边界：CRL 通过共享文件系统/挂载卷分发，不提供 HTTP 拉取端点；签发方私钥不进入服务端（服务端仅需公钥）；`status()` 不扫描审计日志但会 stat/必要时读取 CRL 文件。

### 5.12 锚点历史链与锚点/审计链联合回滚检测

- 配置：`AUDIT_ANCHOR_HISTORY_PATH` 指定追加式锚点历史链 JSONL 文件。必须同时配置 `AUDIT_ANCHOR_PATH`，且历史文件路径不能与审计日志或当前锚点文件相同；否则实例标 `unhealthy`、`last_error` 记录配置错误并拒绝写入（`AUDIT_FAIL_CLOSED=1` 时 REST 503 / 1006、MCP `audit unavailable`）。API 与 MCP 共享同一审计/锚点/历史文件时，同一文件锁内先原子更新当前锚点，再追加历史行并 fsync。
- 历史行格式：`{"version":1,"history_seq":N,"prev_hash":"…64位…","recorded_at":"…","anchor":{完整锚点对象（含签名/key_id/public_key）},"entry_hash":"…64位…"}`；`entry_hash` 复用链条目哈希算法（配置 `AUDIT_HMAC_KEY` 时 HMAC-SHA256，否则 SHA-256）对除 `entry_hash` 外的历史行字段做 canonical JSON 计算；首条 `prev_hash` 为 64 个 `0`。
- 失败语义：历史追加失败按锚点失败处理（`anchor_failures` 递增、`anchor_writes` 不递增、`record()` 返回 false、`last_error` 以 `anchor history write failed:` 开头）；当前锚点与审计行可能已落盘，`verify` 会因历史链落后/不连续判 `valid=false`，提示人工核查而非静默跳过。
- 校验：`GET /api/v1/audit/verify` 与 `GET /api/v1/audit/export` 完整扫描历史 JSONL，校验 `version=1`、`history_seq` 从 1 连续、`prev_hash` 链、`entry_hash`、每条 `anchor` 的 `seq`/`head_hash`/`algorithm` 及相邻锚点 `seq` 连续；随后对比历史尾与当前锚点、审计链头。原因包括 `anchor rollback detected`（历史尾 seq 大于当前锚点，识别审计日志与锚点一起回滚到旧快照）、`anchor history behind anchor`、`anchor history head mismatch`、`anchor history tail mismatch`、`anchor history ahead of audit head`、`anchor history missing`、`anchor history empty`、`anchor history read failed`、`anchor history invalid JSON at line N`、`anchor history entry_hash mismatch at line N`、`anchor history prev_hash mismatch at line N` 等；`anchor_history.valid=false` 会使整体 `valid=false`。
- 响应与导出：`verify` 新增顶层 `anchor_history` 块 `{configured, exists, valid, entries, first_seq, last_seq, head_hash, reason}`；`export` 的 `manifest` 复制同一 `anchor_history` 评估结果并纳入 manifest 签名保护（未配置时为 `disabled` 占位）。
- 状态与指标：`/audit/status` 新增 `anchor_history_configured`；`/metrics` 新增 `ecommerce_compliance_audit_anchor_history_configured`（未配置 0，配置 1）。
- 兼容性与边界（v0.5.12 时）：`scripts/verify_audit_bundle.py` 不读取锚点/历史文件，也不重新评估回滚，只校验 manifest 签名与审计条目链；v0.5.13 已通过证据包顶层 `anchor_evidence` 补齐离线重放能力，见 5.13。

### 5.13 证据包离线锚点证据与回滚校验

- 导出：`GET /api/v1/audit/export` 新增顶层 `anchor_evidence`（与 `manifest` 在同一把审计读锁内采集）：`{anchor_configured, anchor_exists, anchor, anchor_read_error, history_configured, history_exists, history, history_parse_error, history_read_error}`。`anchor` 为解析后的当前锚点对象（文件不存在/坏 JSON/未配置时为 `null`）；`history` 为解析后的历史行数组（文件不存在/坏 JSON/未配置时为 `null`，坏 JSON 时 `history_parse_error` 给出 `anchor history invalid JSON at line N`）。不含私钥、HMAC 密钥与原文；旧证据包无该字段时离线校验保持兼容。
- 离线校验：`verify_audit_bundle.py` 报告新增 `anchor_check` 块 `{provided, anchor_valid, anchor_reason, anchor_seq, anchor_head_hash, history_valid, history_reason, history_entries, history_first_seq, history_last_seq, history_head_hash, rollback_detected}`。`provided=false` 表示旧包无原始证据；若 manifest 中 `anchor.valid=false` 或 `anchor_history.valid=false`，即使无原始证据也会判 `valid=false`。
- 锚点重放：有 `anchor_evidence.anchor` 时离线校验锚点 `seq`/`head_hash`/`algorithm`、Ed25519 锚点签名（`signature_algorithm="ed25519"`、`key_id` 不在吊销集合、`public_key` 匹配外部可信公钥、`_verify_ed25519_manifest` 验签）或 HMAC 锚点签名，并对比审计链 `last_seq`/`head_hash`；原因包括 `anchor signature invalid`、`anchor signing key revoked`、`anchor signing key mismatch`、`anchor signing key unavailable`、`anchor ahead of audit head`、`anchor behind audit head`、`anchor head mismatch`、`anchor missing`、`anchor invalid JSON`、`anchor read failed` 等。
- 历史重放与回滚：有 `anchor_evidence.history` 时完整重放 `version=1`、`history_seq` 从 1 连续、`prev_hash` 链、`entry_hash`（按链算法 HMAC/SHA-256 重算）、每条锚点 `seq`/`head_hash`/`algorithm` 与相邻 `seq` 连续，再对比历史尾与当前锚点及审计链头；历史尾 seq 大于当前锚点时报 `anchor rollback detected` 且 `rollback_detected=true`，其余覆盖 `anchor history behind anchor`、`anchor history head mismatch`、`anchor history tail mismatch`、`anchor history ahead of audit head`、`anchor history missing`/`empty`/`read failed`/`invalid JSON at line N`/`entry_hash mismatch at line N`/`prev_hash mismatch at line N` 等。坏 JSON、缺失、回滚、篡改均计入 `errors` 并使整体 `valid=false`。
- 交叉核对：离线重放结果与签名 `manifest.anchor`/`manifest.anchor_history` 的 `seq`/`head_hash`/`entries`/`last_seq`/`head_hash` 不一致时报 `manifest anchor mismatch with anchor_evidence` / `manifest anchor_history ... mismatch`，防止签名摘要与原始证据被拆开替换。
- 兼容性：未配置锚点/历史时 `anchor_evidence` 仍输出 `disabled` 占位，离线 `anchor_check.anchor_valid/history_valid` 为 `null`；旧包（无 `anchor_evidence`）与旧 CLI 调用方式保持兼容；Ed25519 manifest + HMAC 链的包仍需同时提供 `--hmac-key` 重算链与历史行哈希；REST 检测、审计写入与规则行为不变。

### 5.14 审计链头检查点与离线防完整回滚

`GET /api/v1/audit/checkpoint`

- 权限：与 `/api/v1/audit/verify`、`/api/v1/audit/export` 一致——多租户模式仅 `admin` 可调用，`tenant` 返回 403 / 1005；未启用鉴权时开放；不占用租户限流配额。
- 行为：在与 `verify` 相同的读锁内校验全部审计段并返回紧凑链头检查点（不返回 `entries`/`segments`/`anchor_evidence`，不含原文与任何密钥）；外部系统应定期拉取并独立留存（对象存储/WORM/异地日志/工单等），作为后续离线校验的可信时间点。
- 字段：`checkpoint_version=1`、`generated_at`、`generated_by`（admin 租户名或 `anonymous`）、`enabled`、`algorithm`（`sha256` / `hmac-sha256`）、`first_seq`/`last_seq`/`head_hash`、`checked_lines`/`chained_entries`/`legacy_entries`/`invalid_entries`、`segment_count`、`anchor`、`anchor_history`、`signature_algorithm`（`ed25519` / `hmac-sha256` / `none`）、可选 `key_id`/`public_key` 与 `signature`。Ed25519 对除 `signature` 外的全部字段 canonical JSON 签名；HMAC-SHA256 使用同一 canonical 规则；`signature_algorithm` 本身也被签名覆盖。
- 离线校验：`python scripts/verify_audit_bundle.py --bundle bundle.json --checkpoint checkpoint.json --public-key audit_signing_public.pem`（可用 `--require-signed-checkpoint` 拒绝 unsigned 检查点；HMAC 检查点使用 `--hmac-key`；文件可为 API 响应包装或原始对象）。离线先验证检查点结构、签名、可信公钥匹配与 `key_id` 吊销，再对比证据包：证据包 `last_seq` 必须不小于检查点；同 seq 要求 `head_hash` 与 `checked_lines` 一致；证据包更新时必须在 `entries` 中找到检查点 `last_seq` 对应条目且 `entry_hash` 等于检查点 `head_hash`，同时 `checked_lines` 大于检查点；`checked_lines`/`legacy_entries` 低于检查点也判回滚。原因包括 `bundle behind checkpoint: seq 3 < 5`、`bundle behind checkpoint: checked_lines ...`、`bundle behind checkpoint: legacy_entries ...`、`checkpoint head mismatch at seq N`、`bundle missing checkpoint seq N`、`checkpoint checked_lines mismatch`、`checkpoint first_seq mismatch`、`checkpoint signing key revoked`/`mismatch`/`unavailable`、`checkpoint signature invalid`/`required`/`missing`、`checkpoint HMAC key required`、`checkpoint reports invalid_entries=N` 等。
- 报告块：`checkpoint_check` 为 `{provided, valid, reason, signature_algorithm, signature_valid, signature_required, key_id, checkpoint_generated_at, checkpoint_last_seq, checkpoint_head_hash, checkpoint_checked_lines, bundle_last_seq, bundle_head_hash, bundle_ahead, matched_head_hash, behind_checkpoint}`；未传 `--checkpoint` 时 `provided=false`，旧调用方式与旧证据包行为不变。`checkpoint_check.valid=false` 计入 `errors` 并使整体 `valid=false`（退出码 1）。
- 边界：检查点必须由外部可信方独立留存并配合签名校验，才能抵御能同时改写审计日志、当前锚点、锚点历史与 manifest 的攻击者把本地状态整体回滚到旧一致快照；未签名检查点可检出误删或意外回滚，但无法抵抗能同时改写检查点文件者。检查点也是某一时刻的快照，不替代持续的外部存档。

### 5.15 外部检查点采集与防回滚归档工具

`scripts/fetch_audit_checkpoint.py`（运维侧脚本，不新增服务端接口）

- 拉取与验签：`python scripts/fetch_audit_checkpoint.py --url http://127.0.0.1:8000 --out-dir /var/lib/frame-audit-checkpoints --public-key audit_signing_public.pem`（`--api-key` 省略时读取 `AUDIT_API_KEY` / `API_KEY`；HMAC 模式用 `--hmac-key` 或 `AUDIT_HMAC_KEY`；支持多公钥轮换、`--public-key-dir`、`--revoked-key-id`、`--revocation-list` + `--revocation-public-key`）。默认要求 Ed25519 或 HMAC 签名并拒绝 `signature_algorithm="none"`；仅本地未签名测试环境显式传入 `--allow-unsigned`。检查点 `invalid_entries != 0`、`enabled=false`、结构异常、验签失败、签名密钥被吊销或吊销列表过期/无效均失败关闭（退出码 1，不落盘）。
- 外部只追加归档：归档目录包含 `checkpoint_00000001.json` 等不可变快照（服务端签名的检查点原文）、`index.jsonl`（每行一条 `version=1` 索引，含 `archive_seq`、`saved_at`、`file`、`sha256`、检查点摘要字段、`prev_hash`/`entry_hash` 的 SHA-256 哈希链）与 `latest.json`（最新检查点原文，可直接作为 `verify_audit_bundle.py --checkpoint` 输入）。文件先写临时文件并 fsync 后原子替换，索引与快照同步落盘；服务端签名检查点本身仍是可独立验证的信任根。
- 防回滚/分叉：新检查点与归档上一份状态对比——`last_seq` 变小或 `first_seq` 丢失/变化判 `checkpoint rollback detected`；同 seq 但 `head_hash` 不同判 `checkpoint equivocation detected`（即使持合法签名密钥重签）；同 seq 但 `checked_lines`/`chained_entries`/`legacy_entries`/`segment_count`/`algorithm` 漂移判 `checkpoint chain state changed at same seq N`；更新时要求 `checked_lines`/`chained_entries` 前进且 `legacy_entries` 不回退。链路状态与上一份相同（仅 `generated_at`/签名变化）时幂等返回 `status="unchanged"`，不重复追加。
- 归档校验：`python scripts/fetch_audit_checkpoint.py --verify-only --out-dir ... [信任参数]` 逐行验证索引哈希链/顺序、文件 sha256、快照摘要与状态单调性、`latest.json` 一致性，并用给定信任参数复验全部归档检查点签名；未签名归档需显式 `--allow-unsigned`。成功退出码 0，任一失败退出码 1 并输出 `errors`。
- 输出：成功/幂等时 stdout 为 JSON 摘要（`status=stored|unchanged`、`archive_seq`、`file`、`sha256`、`entry_hash`、`prev_hash`、`latest_path`、`saved_at` 以及 `checkpoint` 验签摘要，不含 API Key、HMAC 密钥或私钥）；失败时输出 `{"status":"error","error":"..."}` 并退出码 1（信任参数文件读取错误退出码 2）。
- 边界：采集器提供的是“定期把链头钉在外部”的执行工具，仍需外部存储（WORM/对象存储版本控制/异地日志/工单）保证归档目录本身不可被同时改写或删除；归档索引哈希链用于发现本地归档被删改/乱序，防伪造依赖每份检查点上的服务端签名与外部信任公钥；检查点只包含链头与摘要，不包含条目原文。

### 5.16 外部归档多副本见证（镜像）与一致性修复

`scripts/fetch_audit_checkpoint.py` 扩展（运维侧脚本，服务端接口与归档格式不变）

- 多副本写入：在 `--out-dir` 主归档之外，可重复传入 `--mirror-dir` 指定多个独立镜像归档目录（目录重复或与主目录解析为同一路径时退出码 2）。每个副本都由相同的编号快照、`index.jsonl` 与 `latest.json` 组成，并与 v0.5.15 单副本格式完全兼容。
- 前缀一致性：写入前先扫描全部副本，要求任一结构/哈希链/快照文件校验失败的副本立即失败关闭；任一副本的历史必须是历史最长副本（领先副本，长度相同时优先 `--out-dir`）的精确前缀，否则报 `archive divergence detected: <mirror> differs from <leader> at archive_seq N (<field>)`，不向任何副本写入。
- 回滚/分叉/漂移：新检查点仍与领先副本最新状态执行 v0.5.15 的 `_evaluate_transition` 校验（回滚、同 seq 分叉、同 seq 状态漂移、`checked_lines`/`chained_entries` 不前进等），校验失败时不改动任何副本。
- 追赶修复：若某镜像缺失整个目录或落后于领先副本的合法前缀，采集器会在确认新检查点合法后，从领先副本逐条复制缺失快照与原索引行、原子更新 `index.jsonl` 与 `latest.json`；仅发生追赶修复时返回 `status="repaired"` 与 `repaired_dirs` 列表。允许主归档落后并由镜像修复主归档（以领先镜像为源），修复后所有副本历史一致。
- 新增快照：向所有副本写入同一份检查点原文，并使用同一 `saved_at` 生成索引行，因此各副本同一 `archive_seq` 的 `sha256`、`prev_hash`、`entry_hash` 与检查点摘要完全一致；某副本写入失败会失败关闭（退出码 1），下次采集可基于仍合法的领先副本自动修复落后副本（若某副本在索引已更新但 `latest.json` 未更新等中途失败下出现自身结构无效，仍会先报 `archive integrity check failed`，需先恢复该副本或删除它后由领先副本重建）。
- 输出：单副本时保持 v0.5.15 字段；配置镜像后顶层仍为主归档摘要，并增加 `mirror_count`、`repaired_dirs` 与 `targets`（逐副本 `{out_dir,status,archive_seq,file,sha256,entry_hash}`，`status` 为 `stored|unchanged|repaired`）。
- 校验：`--verify-only --out-dir ... --mirror-dir ... --mirror-dir ... [信任参数]` 会逐个校验副本结构完整性、全部检查点签名，并要求所有副本条目数及逐行 `archive_seq`/`file`/`sha256`/`prev_hash`/`entry_hash`/`saved_at` 完全一致；报告新增 `mirror_dirs`、`mirror_count`、`mirrors_consistent` 与 `archives`（逐副本文档与错误列表），镜像错误带 `[目录]` 前缀；任一失败或跨副本不一致时 `valid=false`、退出码 1。
- 边界：多副本用于抵抗单个外部归档目录被误删、截断或回滚，以及发现某一副本被篡改/分叉；若多个副本位于同一主机、同一凭证或同一可写存储域，攻击者仍可同时改写全部副本。生产环境应把镜像放在相互独立的存储账号/故障域/WORM 或版本控制桶，并保持至少一个离线/异地见证；副本追赶从领先副本复制原始字节，仍需每份检查点上的服务端签名与外部信任公钥来防伪造，多副本本身不构成独立签名权威（采集器独立 Ed25519 见证签名见 5.18）。

### 5.17 流式审计证据包导出与流式离线校验

`GET /api/v1/audit/export/stream` 流式导出（v0.5.17 新增；`/api/v1/audit/export` 全量接口与字段保持兼容）

- 权限与限流：与 `/api/v1/audit/export` 一致，多租户模式仅 `admin` 可调用，`tenant` 返回 HTTP 403 / `code=1005`；未启用鉴权时开放；不占用租户限流配额。
- 响应：HTTP 200，`Content-Type: application/x-ndjson`，响应头 `Cache-Control: no-store`、`X-Audit-Stream-Version: 1`、`Content-Disposition: attachment; filename="audit-export.ndjson"`。服务端先在审计读锁内把全部记录写入私有临时文件，写完后释放锁再按 64KB 分块流式返回；响应结束或客户端断开后自动删除临时文件，服务端内存不随条目总量增长，客户端可边收边落盘。
- 行格式（每行一个 UTF-8 JSON 对象，行顺序固定）：
  1. `{"type":"header","stream_version":1,"generated_at":"...","generated_by":"...","algorithm":"sha256|hmac-sha256"}`——首行，`generated_at`/`generated_by` 与最终 `manifest` 一致，`algorithm` 供离线在读到 manifest 前重算每条 `entry_hash`。
  2. `{"type":"entry","entry":{...}}`——逐条审计条目，与全量导出的 `entries` 顺序、内容完全一致（不含原文与明文密钥）。
  3. `{"type":"manifest","manifest":{...}}`——与 `/api/v1/audit/export` 的 `manifest` 同结构同签名算法（HMAC / Ed25519 / 未签名）；全量证据包可逐字段等价替换。
  4. `{"type":"anchor_evidence","anchor_evidence":{...}|null}`——锚点与锚点历史原始证据，与全量导出顶层 `anchor_evidence` 相同。
  5. `{"type":"end","complete":true,"entry_count":N}`——结束标记，`N` 必须等于前面 `entry` 行数；缺该行视为流被截断。
- 离线校验：`scripts/verify_audit_bundle.py --bundle-stream audit-export.ndjson [--checkpoint ...] [--hmac-key ...] [--public-key ...] [--revocation-list ...]` 逐行校验，内存只保留当前行与检查点目标条目，不随条目总量增长。报告字段与全量校验一致，另含 `stream_version`、`stream_complete`、`entry_count`；有效流报告 `valid=true`、`stream_complete=true`，`checked_lines`/`chained_entries`/`legacy_entries`/`first_seq`/`last_seq`/`head_hash`/`manifest_signature`/`anchor_check`/`checkpoint_check` 与同一数据全量证据包校验结果等价。
- 失败关闭条件：缺少 `header`/`manifest`/`anchor_evidence`/`end`、重复 `header`/`manifest`/`anchor_evidence`/`end`、空行/非法 JSON/未知记录类型、`header.algorithm` 与 `manifest.algorithm` 不一致、`entry` 出现在 `manifest` 之后、`anchor_evidence`/`end` 出现在 `manifest` 之前、`end.complete` 非 `true`、`end.entry_count` 与实际条目数不符、`end` 后存在尾随数据、任一条目链哈希/序号/前哈希不匹配、manifest 计数/分段/锚点与逐行累计不一致、manifest 签名或锚点证据验签失败、检查点回滚/链头不匹配等，均使 `valid=false`、CLI 退出码 1。
- 参数互斥：`--bundle` 与 `--bundle-stream` 必须且只能提供一个，同时提供或都不提供时 argparse 以退出码 2 拒绝；`--bundle` 旧行为不变。
- 边界：临时文件落在服务进程临时目录（需保证磁盘空间大于单次导出大小）；流式导出降低服务端堆内存与首字节等待，但不改变全量导出的快照语义：导出过程仍持有审计读锁直到临时文件写完，期间正常检测请求的审计写入会等待读锁释放；客户端中断时已生成临时文件会被清理。流式校验不替代外部检查点/多副本归档，仍需用 `--checkpoint` 或 `fetch_audit_checkpoint.py` 检出完整回滚。

### 5.18 采集器独立见证签名（witness.json）与归档校验

`scripts/fetch_audit_checkpoint.py` 扩展（运维侧脚本，不新增服务端接口；旧归档格式完全兼容）

- 独立信任根：采集器可配置与审计服务端签名私钥分离的 Ed25519 见证私钥 `--witness-signing-key`（默认读取环境变量 `AUDIT_WITNESS_SIGNING_KEY_PATH`；PEM 或 base64(PEM)，兼容字面 `\n`），可选 `--witness-key-id` 标签（须符合 `[A-Za-z0-9._:-]{1,128}`；省略时派生成 `ed25519:<sha256(原始公钥)前16位>`）。私钥只用于本地签名，任何输出、归档文件与报告中都不包含私钥。
- 见证文件 `witness.json`：在 `stored`、`unchanged`（含补签旧无见证归档）与 `repaired` 流程结束后，采集器用同一份内容原子写入主归档与全部 `--mirror-dir` 副本。格式为 `{"witness_version":1,"witnessed_at":"...","witness_key_id":"...","witness_public_key":"<base64 raw 32B>","archive_version":1,"archive_seq":N,"file":"checkpoint_0000000N.json","sha256":"...","prev_hash":"...","entry_hash":"...","saved_at":"...","signature":"<base64 Ed25519>"}`；`signature` 为对除 `signature` 外字段的规范 JSON（`sort_keys`、紧凑分隔、UTF-8）的 Ed25519 签名。见证通过 `entry_hash`/`prev_hash` 绑定当前归档头及整条索引哈希链，`sha256` 绑定快照原文。
- 采集期校验与失败关闭：若任一副本已存在 `witness.json`，采集器在推进/修复任何副本前先以 `--witness-public-key`（可重复，轮换期可同时传旧公钥；`--witness-signing-key` 派生的公钥自动加入信任集）与 `--witness-revoked-key-id` 复验既有见证；错误公钥、错误签名、绑定头不匹配或被吊销均退出码 1 且不写入。已有见证归档在未提供 `--witness-signing-key` 时拒绝推进/修复；`store_checkpoint` 等绕过见证的写入路径同样拒绝（需走 `ingest_checkpoint` 见证签名路径）。`witness.json` 存在但缺少索引/快照、JSON 非法、结构异常或与最新索引行 `archive_seq`/`file`/`sha256`/`prev_hash`/`entry_hash`/`saved_at` 不一致时，扫描阶段即报 `witness attestation mismatch: <字段>` 使归档 `valid=false`。
- 离线校验：`--verify-only --out-dir ... [--mirror-dir ...] --witness-public-key witness_public.pem [--witness-revoked-key-id ...]` 对每个副本校验 `witness.json` 结构、绑定头、可信公钥匹配、吊销与 Ed25519 签名，并要求所有副本都具备有效见证；报告新增 `witness_present`、`witness_required`、`witness_verified`、`witness_key_id`、`witness_public_key`、`witnessed_at`、`witness_archive_seq`，`archives` 逐项同步包含见证状态与错误前缀。见证存在但未提供任何可信见证公钥时报 `witness attestation present; trusted witness public key required`；提供了见证公钥而缺失 `witness.json` 时报 `witness attestation missing`；公钥不匹配报 `witness signing key mismatch`；签名被篡改报 `witness signature invalid`；`key_id` 命中吊销报 `witness signing key revoked`。
- 输出：采集摘要在主归档摘要上新增 `witness` 对象 `{present,archive_seq,entry_hash,witness_key_id,witness_public_key,witnessed_at}`；`--verify-only` 报告顶层与 `archives` 中体现见证校验结果。未启用见证参数且归档无 `witness.json` 时，旧行为与旧输出保持兼容；未启用见证参数但归档存在 `witness.json` 时默认失败关闭，避免静默忽略已启用见证的归档。
- 边界：见证是采集器独立私钥对“当前归档头+索引哈希链”的 Ed25519 认证，可抵抗能篡改/重写归档索引和检查点文件但不掌握采集器见证私钥的攻击者（即使其拿到审计服务端签名密钥并重签检查点）；仍不能防止把主归档、全部镜像与见证一起回滚到某个更早的有效见证状态或整目录删除，需依赖外部不可同时改写的存储/异地副本/独立更低回滚下限。见证只证明采集器见过该归档头，不替代服务端检查点自身的签名与审计链完整性校验；生产上应把见证私钥放在采集器独立密钥域或受控 HSM 中，与 API/MCP 审计签名密钥、镜像存储凭证分离，并单独离线留存见证公钥用于验证。

### 5.19 追加式见证历史链（witness_history.jsonl）与外部回滚锚点

`scripts/fetch_audit_checkpoint.py` 扩展（运维侧脚本，不新增服务端接口；v0.5.18 legacy v1 见证归档保持兼容）

- 见证 v2：`witness_version` 升级为 `2`，新增 `witness_seq`（从 1 起严格递增）与 `prev_witness_hash`（首条为 64 个 `0`，其后等于 `sha256(canonical JSON(上一份已签名 witness 文档))`）。原有字段、签名方式与绑定语义保持不变。
- 历史链 `witness_history.jsonl`：每次采样、同状态补签或镜像修复签发新见证时，采集器在主归档与全部镜像原子写入同一份 `witness_history.jsonl`（每行是一份规范 JSON 的已签名 v2 witness 记录，按 `witness_seq` 追加），并同步原子更新 `witness.json` 为最新记录；历史记录逐条绑定对应归档行的 `archive_seq`/`file`/`sha256`/`prev_hash`/`entry_hash`/`saved_at`，且 `archive_seq` 非递减。任一副本已有历史必须是领先历史的精确前缀，否则在写入前报 `witness history divergence detected` 并失败关闭。
- 离线校验：`--verify-only` 新增结构/哈希链校验（序号连续、`prev_witness_hash` 与上一记录哈希一致、每条记录均为 v2、每条记录 Ed25519 签名/公钥/吊销/归档行绑定有效、镜像历史记录与主归档一致）。历史最新记录必须与当前 `witness.json` 完全一致；v2 `witness.json` 缺少历史报 `witness history missing for witness_version=2`；历史存在但缺少 `witness.json` 报 `witness history exists without witness attestation`；历史存在但 `witness.json` 为 legacy v1 报 `witness history exists but witness.json is legacy version`；当前见证与历史最新记录不一致报 `witness.json does not match latest witness history record`；镜像历史与主归档不同报 `witness history differs from <primary>`。v0.5.18 的 legacy v1 无历史见证归档仍可通过校验，并在带见证签名私钥同状态重采时自动升级为 v2 seq=1 与历史首条记录。
- 外部回滚锚点：`--witness-anchor PATH` 可重复指定，写入时在签发并写入新见证后原子更新锚点文件，格式为 `{"anchor_version":1,"updated_at":"...","witness_seq":N,"witness_hash":"<已签名 witness 记录规范 JSON 的 sha256>","archive_seq":N,"entry_hash":"..."}`；已有锚点领先于当前归档历史（`anchor_seq > len(history)`）报 `witness anchor rollback detected`、同 `witness_seq` 但哈希或归档绑定不同报 `witness anchor equivocation detected`、旧锚点与历史对应记录不一致报 `witness anchor mismatch`，且这些预检在任何归档行/见证写入前执行。`--witness-anchor` 脱离 `--witness-signing-key` 使用时 CLI 退出码 2。
- 校验锚点：`--verify-only --witness-anchor PATH` 读取锚点文件并把锚点作为历史下界，历史长度不足报 `witness history rollback detected: history seq X < anchor seq Y`（无历史报 `history missing`），对应序号记录哈希或归档绑定不匹配报 `witness history diverged from anchor at seq N: ...`；锚点文件缺失/非法 JSON/结构错误时 CLI 退出码 2。
- 报告字段：顶层与 `archives` 新增 `witness_version`、`witness_seq`、`witness_prev_hash`、`witness_hash`、`witness_history_present`、`witness_history_count`、`witness_history_verified`、`witness_history_latest_hash`、`witness_anchor_required`、`witness_anchor_verified`、`witness_anchor_reports`；顶层新增跨副本 `witness_history_consistent`。采集摘要的 `witness` 对象新增 `witness_version`/`witness_seq`/`prev_witness_hash`/`witness_hash`/`history_count`/`anchors`。
- 轮换/吊销语义：历史链中每条记录都按当前信任公钥与吊销列表验签，轮换见证密钥后必须保留旧公钥（仅配置新公钥会因历史第 1 条 `witness signing key mismatch` 失败关闭）；吊销旧见证密钥会使包含其签名的历史失败关闭（`witness history entry N: witness signing key revoked`）。
- 边界：追加式历史链与外部锚点共同抵抗“归档索引+镜像+当前 witness 一起回滚到旧一致快照”；攻击者若同时掌握所有归档副本且能改写全部外部锚点，仍可整体回滚到更早锚点状态。生产环境应将 `--witness-anchor` 指向独立存储/不同凭证域并保留多个历史锚点副本，配合 WORM/对象存储版本控制与离线留存。

### 5.20 见证历史链分段归档（段文件 + manifest）

`scripts/fetch_audit_checkpoint.py` 扩展（运维侧脚本，不新增服务端接口；v0.5.19 及更早的单文件历史归档保持兼容）

- 分段阈值：新增 `--witness-history-max-records N`（默认 `0` 表示禁用分段，负数退出码 2）。每次签发新见证时，以“已有已封存段 + 当前活动历史 + 新记录”计算分区；若活动记录数超过 `N`，从最旧的活动记录起按每段 `N` 条切出不可变段文件，直到活动历史不超过 `N`；活动历史至少保留最新 1 条（含新见证）。已有封存段永不改写；旧的无 manifest 单文件历史也可在启用阈值后的下一次写入时按相同规则切分归档。
- 段文件与清单：段文件位于 `witness_history_segments/segment_00000001.jsonl`（`segment_\d{8}.jsonl`），每行是一份规范 JSON 的已签名 v2 witness 记录，段内记录按 `witness_seq` 连续且与前一封存段哈希衔接。`witness_history_manifest.json` 格式为 `{"manifest_version":1,"updated_at":"...","segment_count":1,"sealed_count":N,"last_seq":N,"last_hash":"<封存段最后一条 witness 记录哈希>","segments":[{"segment_index":1,"file":"segment_00000001.jsonl","first_seq":1,"last_seq":N,"record_count":N,"first_hash":"...","last_hash":"...","sha256":"<段文件字节 sha256>"}]}`；`segment_count`、`sealed_count`、`last_seq` 与各段 `first_seq`/`last_seq`/`record_count` 必须连续自洽。
- 写入同步与镜像修复：主归档与全部 `--mirror-dir` 副本同步写入同一份段文件、manifest 与活动 `witness_history.jsonl`/`witness.json`；对落后或缺少分段的镜像，会从领先历史补齐所有缺失段文件并更新 manifest/活动历史（已有同名段文件内容不同则报 `witness history segment conflict` 并失败关闭；单个副本写入异常时尝试回滚该副本的 manifest/活动历史/witness 与本次新建段文件）。`_resolve_witness_base_history` 要求同长度的领先副本 manifest 与段布局完全一致，否则报 `witness history segment layout differs across archives`。
- 离线校验：`--verify-only` 读取 manifest 并顺序验证每个封存段：manifest 结构/边界/连续段序号、段文件存在性、段文件 sha256、段文件规范 JSONL 字节、段记录数、首尾记录哈希与 `first_seq`/`last_seq`、跨段 `witness_seq`/`prev_witness_hash`/`archive_seq` 单调性、对应归档行绑定、逐条 Ed25519 签名/公钥/吊销；再校验活动 `witness_history.jsonl` 从 `sealed_count+1` 接续封存段链且最新记录与 `witness.json` 一致。`witness_history_count` 为封存段与活动历史的逻辑总条数。失败关闭错误包括 `witness_history_segments: witness history segments directory exists without manifest`、`witness history segment N: segment file missing`、`witness history segment N: sha256 mismatch`、`witness history segment N: non-canonical JSONL bytes`、`witness history segment N: segment metadata does not match records`、`witness history segment N: record count ... != ...`、`witness history line M: ...`（活动历史沿用既有错误前缀）、`witness_history_segments: unexpected witness history segment entry`、`witness_history.jsonl: active witness history missing for segmented archive`、`witness_history.jsonl is empty`；跨副本段布局不同报 `[mirror] archive divergence detected: witness history segment layout differs from <primary>` 且 `witness_history_consistent=false`。
- 报告字段：顶层与 `archives` 新增 `witness_history_manifest_present`、`witness_history_segment_count`、`witness_history_sealed_count`、`witness_history_active_count`、`witness_history_segments_verified`（无分段旧归档视为通过；manifest 或任一段文件校验失败为 false）；采集摘要 `witness` 新增 `history_manifest_present`/`history_segment_count`/`history_sealed_count`/`history_active_count`/`history_rotated_segments`。
- 锚点与轮换：外部锚点 `--witness-anchor` 的 `witness_seq` 基于完整逻辑历史（封存段+活动历史），锚点可落在封存段内；回滚/分叉/不匹配预检与 `witness history rollback detected` 行为保持一致。轮换/吊销继续对完整逻辑历史逐条按当前信任公钥与吊销列表验签，封存段不会削弱签名历史要求。
- 兼容与边界：无 manifest 且无段目录的旧归档完全按 v0.5.19 单文件历史校验（报告段计数为 0、`witness_history_segments_verified=true`）；存在段目录但无 manifest、存在 manifest 但活动历史缺失等均失败关闭。当前未实现自动清理/保留期删除（段文件只增不减，需外部留存策略配合）、远程对象存储分段清单或 WORM 事务写入；manifest 本身不是签名对象，但其内容与段文件 sha256、哈希链、逐条签名及外部锚点交叉校验，任意篡改都会失败关闭。

### 5.22 外部见证锚点嵌入式 Ed25519 签名（v0.5.22）

`scripts/fetch_audit_checkpoint.py` / `--witness-anchor` 扩展（运维侧脚本，不新增服务端接口）

- 锚点格式：在 v0.5.19 锚点字段（`anchor_version=1`、`updated_at`、`witness_seq`、`witness_hash`、`archive_seq`、`entry_hash`）基础上新增 `anchor_signature_version=1`、`signed_at`、`witness_key_id`、`witness_public_key`、`signature`；`signature` 为对除 `signature` 外全部字段 canonical JSON 的 Ed25519 签名（base64），`signed_at` 与本次 `updated_at` 相同。
- 写入与迁移：每次采集写入见证时，`_prepare_witness_anchors` 先对已有锚点验证签名（仅当签名字段存在），再执行回滚/同序号分叉/历史绑定预检，最后以当前见证私钥为新锚点签名；v0.5.21 无签名旧锚点允许作为迁移输入，在同一采集流程中补签并原子写入。已有签名锚点字段篡改、签名非法、错误公钥、吊销或部分签名材料缺失均在写入前失败关闭。
- 离线校验：`--verify-only --witness-anchor ...` 强制校验每个锚点的嵌入签名、信任公钥（`--witness-public-key`）与吊销（`--witness-revoked-key-id`）；错误包括 `witness anchor signature missing`、`witness anchor signature malformed`、`witness anchor signing key unavailable`、`witness anchor signing key mismatch`、`witness anchor signing key revoked`、`witness anchor signature invalid`、`unsupported anchor_signature_version`，且仅在签名与历史下界均通过时 `witness_anchor_verified=true`。报告顶层与 `archives` 新增 `witness_anchor_signed`、`witness_anchor_signature_verified`、`witness_anchor_signature_key_ids`，`witness_anchor_reports[]` 新增 `signature_verified`、`witness_key_id`、`witness_public_key`、`signed_at`、`anchor_signature_version`。
- 兼容与边界：不改动服务端审计日志/锚点/证据包格式；旧版无签名锚点在严格 verify-only 下失败关闭，在下一次带见证私钥采集时自动补签；锚点签名密钥轮换时需将旧公钥加入 `--witness-public-key` 信任列表。

### 5.23 外部见证锚点缺失失败关闭与多锚点一致性（v0.5.23）

`scripts/fetch_audit_checkpoint.py` / `--witness-anchor` 扩展（运维侧脚本，不新增服务端接口）

- 缺失失败关闭：配置 `--witness-anchor` 采集时，若任一锚点文件不存在且未显式传入 `--witness-anchor-bootstrap`，CLI 参数预检直接返回退出码 2（stderr 含 `witness anchor missing` 与 `--witness-anchor-bootstrap` 提示），库级 `_preflight_witness_anchor_files` / `_prepare_witness_anchors` / `ingest_checkpoint` 抛出 `witness anchor missing`；不会创建锚点、归档目录或修改任何已有归档文件。`--verify-only` 仍按只读模式加载锚点文件，缺失报 `failed to load witness anchor`（退出码 2）。
- 显式引导：`--witness-anchor-bootstrap` 仅放开“锚点文件不存在时允许创建”，已有锚点仍完整校验签名/信任公钥/吊销并与见证历史比对（回滚、同序号分叉、历史不匹配、签名非法仍失败关闭）。引导重建时采集摘要 `witness.anchors_created` 列出本次新建的路径，`witness.anchor_bootstrap=true`；无缺失时 `anchors_created=[]`。库级调用使用 `witness_anchor_bootstrap=True`。
- 多锚点一致性：写入前预检与 `--verify-only` 对全部 `--witness-anchor` 计算 `(witness_seq, witness_hash, archive_seq, entry_hash)` 状态；任意两个锚点状态不同即报 `witness anchors diverge: ...` 并在写入前/整体校验中失败关闭（即使每个锚点单独都通过签名与历史下界）。verify 报告顶层与 `archives` 新增 `witness_anchor_count`、`witness_anchor_consistent`；分叉时 `witness_anchor_consistent=false`、`witness_anchor_verified=false`（逐锚点 `witness_anchor_reports[]` 仍可各自合法，`witness_anchor_signature_verified` 可反映各自签名有效）。
- 兼容与边界：v0.5.22 旧锚点文件与签名格式不变；此前依赖缺失锚点自动创建的脚本需显式加 `--witness-anchor-bootstrap` 完成首次初始化或确认重建；多锚点部署须保持同步更新（同一次采集同步写全部锚点），历史遗留的不同状态锚点视为分叉并失败关闭。服务端接口、审计证据包格式、REST/MCP 与规则行为不变。

### 5.24 见证/锚点/清单时间戳严格校验与单调回滚保护（v0.5.24）

`scripts/fetch_audit_checkpoint.py` 时间戳完整性扩展（运维侧脚本，不新增服务端接口）

- 严格时间格式：`witness.json` 的 `witnessed_at`/`saved_at`、`witness_history.jsonl` 与封存段的 `witnessed_at`、`witness_history_manifest.json` 的 `updated_at`、`witness_history_manifest.sig` 的 `signed_at`、外部锚点的 `updated_at` 与签名 `signed_at` 必须匹配严格 UTC ISO-8601（`YYYY-MM-DDTHH:MM:SS[.ffffff]Z`、Z 结尾、最多 6 位小数秒、合法日历时间），否则分别报 `<field> malformed` 并失败关闭；非 Z 时区偏移、空格分隔、非法日期或超过 6 位小数秒均拒绝。
- 历史单调性：`--verify-only` 逐条校验 `witness_history.jsonl` 时要求 `witnessed_at` 单调不减，任一条早于前一条报 `witness history entry N: witness history timestamp rollback detected`，`witness_history_verified=false`；采集写入前（`_write_witness_for_items`）拒绝新见证 `witnessed_at` 早于最新历史记录，报 `witness history timestamp rollback detected` 且不写归档/镜像/锚点。
- 锚点时间绑定：锚点 `updated_at` 必须等于其 `witness_seq` 对应见证历史记录的 `witnessed_at`（写入预检 `_preflight_witness_anchor_files` / `_prepare_witness_anchors` 与 `--verify-only` 均校验，报 `witness anchor timestamp mismatch`/`witness anchor timestamp mismatch at seq N`）；锚点签名 `signed_at` 必须等于 `updated_at`，否则报 `witness anchor signature signed_at mismatch`；准备新锚点时若新 `updated_at` 早于既有锚点 `updated_at`，报 `witness anchor timestamp rollback detected` 并零写入。
- 清单与侧车时间顺序：清单 `updated_at` 不得早于最后封存见证记录的 `witnessed_at`（报 `witness history manifest updated_at precedes last sealed witness record`）；侧车签名 `signed_at` 不得早于清单 `updated_at`（报 `witness history manifest signature: signed_at precedes manifest updated_at`），失败时 `witness_history_manifest_signature_verified=false` 并整体校验失败。
- 兼容与边界：不改变任何文件格式或服务端接口；既有 v0.5.20–v0.5.23 合法归档（单调历史、锚点时间一致、清单侧车签名不早于清单时间）继续通过；新增保护只拒绝畸形时间、时间回退与时间不一致的篡改/时钟回滚场景；REST/MCP 与规则行为不变。

### 5.62 策略状态外部锚序列链与持久化锚防回滚状态（v0.5.62）

`scripts/monitor_alert_receiver.py`、`scripts/verify_monitor_alert_checkpoint_witness_set.py` 与状态锚签发 CLI 的运维侧扩展（不新增服务端接口）

- 状态锚链字段：策略状态外部锚可选成对字段 `anchor_sequence` 与 `previous_anchor_sha256`；序号 1 的前序摘要必须为 null，序号 >1 必须为 64 位小写十六进制前序锚摘要；两字段必须成组出现或同时省略，省略时保持 v0.5.61 未链接状态锚兼容但转换校验报 `anchor is not chained`。链字段参与锚自哈希与离线签名。
- 签发 CLI 扩展：`scripts/sign_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor.py` 新增 `--anchor-sequence`、`--previous-anchor` 与 `--anchor-state-out`；前序锚序号须为 N-1 且 `min_pin_policy_sequence` 不得低于前序锚地板；非法组合退出码 2 且不写失败产物。
- 持久化状态锚状态：字段 `state_version=1`、`state_type="frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state"`、`anchor_sequence`、`min_pin_policy_sequence`、`pin_policy_sha256`、`anchor_sha256`、`updated_at` 与自哈希 `state_sha256`；以跨进程锁与临时文件原子替换写入。
- 转换语义：`verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_transition` 支持 initial/idempotent/advance；低序号报 `anchor rollback detected`，同序号不同摘要或地板字段报 `anchor fork at persisted sequence N`，跳号报 `anchor sequence gap`，前序失配报 `previous_anchor_sha256 does not match persisted anchor sha256`，最低策略序号回退报 `anchor min pin policy sequence rollback detected`；失败时不改写状态文件。
- 接收端：新增 `--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor-state <json>`，要求与策略状态锚同时提供；启动预检要求状态文件已存在并完成转换校验后才会进入写状态阶段，`/healthz` 暴露 `trust_root_state_anchor_pin_policy_state_anchor_chained/sequence/previous_sha256` 与 `..._state_configured/sequence/min_pin_policy_sequence/sha256/updated/transition`。
- 离线核验：新增 `--policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor-state`，报告新增 `policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_chained/sequence/previous_sha256/state_configured/state_checked/state_sequence/state_min_sequence/state_sha256/state_transition/state_transition_valid/state_report`；结构或依赖错误退出码 2，回滚/分叉/跳号/前序失配/地板回退使 `valid=false` 并退出码 1。
- 兼容与边界：未提供链字段或锚状态参数时保持 v0.5.61 行为；启用持久化状态锚链可阻止状态锚整体回放到旧合法锚，但状态文件仍需本地 ACL 保护，无法防御同时替换根配置、根状态、策略、策略状态、状态锚及锚状态文件的攻击，需继续依赖外部透明日志、时间戳或离线钉扎。服务端接口、REST/MCP、归档、审计证据包与规则行为不变。

### 5.61 锚钉扎策略状态外部签名锚（v0.5.61）

`scripts/monitor_alert_receiver.py`、`scripts/verify_monitor_alert_checkpoint_witness_set.py` 与新增签发 CLI 的运维侧扩展（不新增服务端接口）

- 策略状态外部锚文档：固定字段 `anchor_version=1`、`anchor_type`、`min_pin_policy_sequence`（正整数，等于所绑定策略的 `pin_policy_sequence`）、`pin_policy_sha256`（64 位小写十六进制，等于所绑定策略的 `pin_policy_sha256`）、`updated_at`（UTC ISO-8601）与自哈希 `anchor_sha256`；加载时严格校验字段、类型、时间与自哈希。
- 外部锚离线签名：固定字段 `signature_version=1`、`signature_type`、`anchor_sha256`、`signer_key_id`、`signature_algorithm="ed25519"` 与 64 字节 base64 `signature`；按根公钥策略配置验签（active/previous_public_only 受信任，revoked/未知拒绝），配置 `require_active_root` 或策略 `require_active_root=true` 时签发根钥必须为 active。
- 接收端参数与失败关闭：新增 `--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor` 与 `--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor-signature`，须成对提供并依赖已有的锚钉扎策略、策略签名与策略状态；配置状态锚后必须提供策略状态。持久化状态序号低于锚地板报 `anchor pin policy state rollback below anchor floor`；策略序号低于锚地板报 `anchor pin policy rollback below anchor floor`；策略序号等于地板但策略摘要不同报 `anchor pin policy fork at anchor floor N: pin_policy_sha256 differs`；策略序号高于地板允许推进；失败发生在状态落盘之前，不改写任何状态文件。
- 签发 CLI：`scripts/sign_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor.py` 接受 `--root-config`、`--private-key`、`--pin-policy`、`--require-active-root`、`--updated-at`、`--anchor-out` 与 `--signature-out`；策略 `require_active_root=true` 时自动要求 active 签发根钥；非法配置退出码 2 且不写任何产物。
- 可观测与离线核验：接收端摘要、`/healthz` 与 listening JSON 新增 `trust_root_state_anchor_pin_policy_state_anchor_configured/valid/min_pin_policy_sequence/pin_policy_sha256/anchor_sha256/signer_key_id/signer_root_status/signer_root_active/signature_valid/signature_sha256/require_active_root/report`；离线核验新增 `--policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor` 与 `--policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor-signature`，报告新增 `policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_configured/valid/min_pin_policy_sequence/pin_policy_sha256/anchor_sha256/signer_key_id/signer_root_status/signer_root_active/signature_valid/signature_sha256/report` 与 `policy_trust_bundle_trust_root_state_anchor_pin_policy_state_below_anchor_floor`；签名无效、回滚或地板分叉使 `valid=false` 并退出码 1，参数依赖缺失或冲突退出码 2。
- 兼容与边界：未提供新参数时保持 v0.5.57/v0.5.58/v0.5.59/v0.5.60 行为；状态锚用于阻止同时回滚策略与策略状态的旧合法组合，但锚、策略与状态文件仍需本地 ACL 与离线备份保护，无法防御同时替换策略、策略状态、锚与锚签名的攻击；服务端接口、REST/MCP、归档、审计证据包与规则行为不变。

### 5.60 部署级锚钉扎策略离线签名与持久化防回滚状态（v0.5.60）

`scripts/monitor_alert_receiver.py`、`scripts/verify_monitor_alert_checkpoint_witness_set.py` 与新增签发 CLI 的运维侧扩展（不新增服务端接口）

- 策略文档与签名：`pin_policy_version=1`、固定 `pin_policy_type`、`pin_policy_sequence`（正整数）、`previous_pin_policy_sha256`（序号 1 为 `null`，序号 >1 为前序策略摘要）、`require_active_root`、`anchor_min_sequence`（正整数）、`anchor_expect_sha256`（64 位小写十六进制或 `null`）、`updated_at`、`pin_policy_sha256`；签名为根钥 Ed25519 离线签名文档，由当前根策略配置校验，支持 active / previous / revoked 状态与 `require_active_root` 严格模式。
- 接收端参数：`--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy`、`...-pin-policy-signature`、`...-pin-policy-state` 必须同时提供，且依赖已有的外部锚、锚签名、锚状态、根配置与根状态。策略中的 `require_active_root` 与全局严格开关取逻辑或，统一约束信任根配置签名、外部锚签名与策略签名；有效钉扎参数改为策略值，同时显式传入原始 `--...-anchor-min-sequence` 或 `--...-anchor-expect-sha256` 时必须与策略完全一致，否则构造器失败关闭。
- 持久化状态与防回滚：状态文档字段固定为 `state_version=1`、固定 `state_type`、`pin_policy_sequence`、`pin_policy_sha256`、`require_active_root`、`anchor_min_sequence`、`anchor_expect_sha256`、`updated_at`、`state_sha256`；校验自摘要，转换状态为 `initial` / `idempotent` / `advance`，拒绝低序号回滚、同序号策略摘要或钉扎字段分叉、跳号与前序策略摘要失配；使用跨进程文件锁与原子替换写入，策略状态缺失时接收端启动失败关闭。
- 签发 CLI：`scripts/sign_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy.py` 接受 `--root-config`、`--private-key`、`--pin-policy-sequence`、`--previous-pin-policy`、`--anchor-min-sequence`、`--anchor-expect-sha256`、`--require-active-root`、`--pin-policy-out`、`--signature-out`、`--pin-policy-state-out`；校验失败退出码 2 且不写任何产物，成功输出 JSON 摘要。
- 离线核验扩展：`--policy-trust-bundle-trust-root-state-anchor-pin-policy` 及其 `-signature`、`-state`；报告新增 `policy_trust_bundle_trust_root_state_anchor_pin_policy_configured` 及策略序号/摘要/严格开关/钉扎值/签名者与根钥状态/签名结果/状态序号与摘要/状态转换及报告等字段。策略签名、状态转换或钉扎失败使 `valid=false` 退出码 1；参数冲突、依赖缺失或结构非法退出码 2。
- 兼容与边界：未提供策略参数时保持 v0.5.57/v0.5.58/v0.5.59 行为；策略与状态文件由部署方妥善保管并离线备份，防止本地同时被篡改；策略参数仍需部署配置传入，但可通过签名与持久化状态检测静默降级、回滚与分叉；服务端接口、REST/MCP、归档、审计证据包与规则行为不变。

### 5.59 外部锚严格 active 根钥与部署级锚钉扎（v0.5.59）

`scripts/monitor_alert_receiver.py`、`scripts/verify_monitor_alert_checkpoint_witness_set.py` 与离线签发 CLI 的运维侧扩展（不新增服务端接口）

- 严格 active 根钥覆盖外部锚：`--require-active-witness-set-policy-trust-bundle-trust-root`（接收端）与 `--require-active-policy-trust-bundle-trust-root`（离线核验）在验证信任根配置签名的同时，传递 `require_active_root=true` 到外部锚离线签名校验；`previous_public_only` / `revoked` 根钥签发的锚报 `signer root key is not active`，接收端启动失败关闭，离线核验 `valid=false` 退出码 1。签发 CLI 新增 `--require-active-root`，要求签发私钥对应当前 active 根钥，否则退出码 2 且不写出产物。
- 部署级锚序号钉扎：接收端 `--witness-set-policy-trust-bundle-trust-root-state-anchor-min-sequence <N>`（`N` 为正整数，须同时提供外部锚与锚签名），要求锚为链式锚（`anchor_sequence` 字段存在）且 `anchor_sequence >= N`；不满足报 `anchor pin requires chained anchor` 或 `anchor sequence below configured minimum: X < N`。
- 部署级锚摘要钉扎：接收端 `--witness-set-policy-trust-bundle-trust-root-state-anchor-expect-sha256 <HEX>`（64 位小写十六进制，须同时提供外部锚与锚签名），要求 `anchor_sha256` 精确匹配；不满足报 `anchor sha256 does not match configured expect sha256`。
- 失败关闭与可观测：钉扎检查发生在写入根状态、锚状态、策略状态与钉扎清单状态之前；失败时接收端以退出码 2 退出且不改写状态文件。`GET /healthz` 与 listening JSON 新增 `trust_root_state_anchor_min_sequence_pin`、`trust_root_state_anchor_expect_sha256_pin`、`trust_root_state_anchor_pin_configured`、`trust_root_state_anchor_pin_valid`、`trust_root_state_anchor_pin_min_sequence_satisfied`、`trust_root_state_anchor_pin_sha256_matches` 与 `trust_root_state_anchor_pin_report`。
- 离线核验扩展：新增 `--policy-trust-bundle-trust-root-state-anchor-min-sequence` 与 `--policy-trust-bundle-trust-root-state-anchor-expect-sha256`；报告新增 `policy_trust_bundle_trust_root_state_anchor_pin_configured/valid/min_sequence/expect_sha256/min_sequence_satisfied/sha256_matches/report`。钉扎失败使 `valid=false` 并退出码 1；参数非正、非 64 位小写十六进制或缺少锚依赖退出码 2。
- 兼容与边界：未提供新参数时保持 v0.5.57/v0.5.58 行为（严格 active 开关组合除外，严格模式下锚签名现在同样要求 active 根钥）；锚钉扎仍需离线记录期望的最小序号/摘要并防止参数被同时篡改；服务端接口、REST/MCP、归档、审计证据包与规则行为不变。

### 5.58 外部签名锚序列链与持久化锚防回滚状态（v0.5.58）

`scripts/monitor_alert_receiver.py`、`scripts/verify_monitor_alert_checkpoint_witness_set.py` 与离线签发 CLI 的运维侧扩展（不新增服务端接口）

- 外部锚链字段：锚文档可选成对字段 `anchor_sequence`（正整数）与 `previous_anchor_sha256`；序列 1 的 `previous_anchor_sha256` 必须为 null，序列 >1 必须为 64 位十六进制前序锚 `anchor_sha256`；两个字段必须同时出现或同时省略，省略时保持 v0.5.57 未链接锚兼容但无法搭配持久化锚状态（转换校验报 `anchor is not chained`）。链字段参与锚自哈希与锚离线签名。
- 离线签发 CLI 扩展：`scripts/sign_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_root_config_state_anchor.py` 新增 `--anchor-sequence <N>`（省略时生成未链接锚）、`--previous-anchor <json>`（序列 >1 必填且序号须为 N-1、`min_root_config_sequence` 不得低于前序锚地板）与 `--anchor-state-out <json>`（输出与新锚匹配的锚状态文档）；非法组合退出码 2 且不写出失败产物。
- 持久化锚状态：固定字段 `state_version=1`、`state_type="frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state"`、`anchor_sequence`、`min_root_config_sequence`、`anchor_sha256`、`root_config_sha256`、`active_key_id`、`updated_at` 与自哈希 `state_sha256`；以跨进程锁和临时文件原子替换写入。
- 状态转换规则：`verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_transition` 支持 initial/advance/idempotent；锚序号低于持久化序号报 `anchor rollback detected`，同序号摘要或地板字段不同报 `anchor fork at persisted sequence N`，序号跳过报 `anchor sequence gap`，前序摘要不匹配报 `previous_anchor_sha256 does not match persisted anchor sha256`，`min_root_config_sequence` 回退报 `anchor min root config sequence rollback detected`；`enforce_..._anchor_state` 在失败时不改写状态文件。
- 接收端参数与可观测：新增 `--witness-set-policy-trust-bundle-trust-root-state-anchor-state <json>`，要求与 `--witness-set-policy-trust-bundle-trust-root-state-anchor`、`--witness-set-policy-trust-bundle-trust-root-state-anchor-signature`、根状态与根配置同时提供；启动预检要求状态文件已存在（缺失即失败关闭，防止删除状态重置），通过后原子推进。`GET /healthz` 与 listening JSON 新增 `trust_root_state_anchor_chained`、`trust_root_state_anchor_sequence`、`trust_root_state_anchor_previous_sha256`、`trust_root_state_anchor_state_configured`、`trust_root_state_anchor_state_sequence`、`trust_root_state_anchor_state_min_sequence`、`trust_root_state_anchor_state_sha256`、`trust_root_state_anchor_state_updated`、`trust_root_state_anchor_state_transition` 等字段。
- 离线核验扩展：新增 `--policy-trust-bundle-trust-root-state-anchor-state`（只读校验，要求锚与锚签名），报告新增 `policy_trust_bundle_trust_root_state_anchor_chained`、`..._anchor_sequence`、`..._anchor_previous_sha256`、`..._anchor_state_configured/checked/sequence/min_sequence/sha256/transition/transition_valid/report` 与 `..._anchor_state_file`；参数缺失/组合冲突或状态文件结构非法退出码 2，锚回滚/分叉/跳号/前序失配/地板回退使 `valid=false` 并退出码 1，状态转换有效（含待推进 advance）通过返回 0。
- 兼容与边界：未提供锚状态参数时保持 v0.5.57 行为；未链接锚仍可仅使用锚地板，但不能启用锚状态链；锚状态文件仍需本地 ACL 保护，无法防御同时替换根配置、根状态、锚、锚签名与锚状态文件的攻击，需继续依赖外部透明日志、时间戳或离线钉扎。服务端接口、REST/MCP、归档、审计证据包与规则行为不变。

### 5.57 根公钥策略配置防回滚状态外部签名锚（v0.5.57）

`scripts/monitor_alert_receiver.py`、`scripts/verify_monitor_alert_checkpoint_witness_set.py` 与离线签发 CLI 的运维侧扩展（不新增服务端接口）

- 外部锚文档：固定字段 `anchor_version=1`、`anchor_type="frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_root_config_state_anchor"`、`min_root_config_sequence`（正整数）、`root_config_sha256`（64 位十六进制）、`active_key_id`、`updated_at`（UTC ISO-8601）与 `anchor_sha256` 自哈希（对除自身外的规范 JSON 计算，加载时严格校验字段/类型/时间/自哈希）。
- 外部锚离线签名：固定字段 `signature_version=1`、`signature_type="frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature"`、`anchor_sha256`（必须等于锚内自哈希）、`signer_key_id`、`signature_algorithm="ed25519"` 与 64 字节 base64 `signature`，签名载荷为去除 `signature` 字段后的规范 JSON；按根配置中根钥状态验签（active/previous_public_only 受信任，revoked/未知拒绝），历史 previous 根钥可继续验证旧锚，严格 active 模式只约束信任根文件签名者。
- 离线签发 CLI：`scripts/sign_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_root_config_state_anchor.py --root-config <json> --private-key <pem> --anchor-out <json> --signature-out <json>`，加载并校验带序列链的根配置，生成锚与签名文档并复核验签，成功退出码 0、非法退出码 2。
- 状态转换与失败关闭：`verify_witness_set_policy_trust_bundle_trust_root_config_transition(..., anchor=...)` 新增锚地板约束：配置外部锚时本地状态文件必须存在（即使锚地板=1，删除状态文件后拒绝重启，防止重置到 seq1）；持久化状态序号低于锚地板或根配置序号低于锚地板均失败；配置序号等于锚地板时其 `root_config_sha256` 与 `active_key_id` 必须匹配锚，否则按锚地板分叉失败；状态推进到更高序列仍允许。无锚时保持 v0.5.56 行为。生产引导需先用无锚模式持久化本地状态并推进到目标序号，再启用对应阶段的外部锚。
- 接收端参数与可观测：新增 `--witness-set-policy-trust-bundle-trust-root-state-anchor <json>` 与 `--witness-set-policy-trust-bundle-trust-root-state-anchor-signature <json>`，必须与根配置、根状态文件及签名/根校验链同时提供；锚结构/自哈希/签名/签名者状态/锚地板任一非法均在启动期失败关闭且不创建/不改写状态文件。`GET /healthz` 与 listening JSON 新增 `trust_root_state_anchor_configured`、`trust_root_state_anchor_min_sequence`、`trust_root_state_anchor_root_config_sha256`、`trust_root_state_anchor_active_key_id`、`trust_root_state_anchor_sha256`、`trust_root_state_anchor_updated_at`、`trust_root_state_anchor_signer_key_id`、`trust_root_state_anchor_signer_root_status`、`trust_root_state_anchor_signer_root_active`、`trust_root_state_anchor_signature_valid`、`trust_root_state_anchor_signature_sha256`、`trust_root_state_anchor_valid` 等字段。
- 离线核验扩展：新增 `--policy-trust-bundle-trust-root-state-anchor` 与 `--policy-trust-bundle-trust-root-state-anchor-signature`（要求根配置与根状态文件），报告新增 `policy_trust_bundle_trust_root_state_anchor_*` 字段与完整签名报告；锚文件缺失/结构非法或参数冲突退出码 2，锚签名/摘要/签名者/锚地板回滚或分叉使 `valid=false` 并退出码 1，成功退出码 0。
- 兼容与边界：无外部锚的旧调用保持 v0.5.56 行为；外部锚文件本身需安全分发与本地 ACL 保护，本地机制仍无法防御同时替换根配置、签名、状态文件与锚文件的攻击，需继续依赖外部透明日志、时间戳或离线钉扎。服务端接口、REST/MCP、归档、审计证据包与规则行为不变。

### 5.56 信任根公钥策略配置序列链与防回滚状态（v0.5.56）

`scripts/monitor_alert_receiver.py` 与 `scripts/verify_monitor_alert_checkpoint_witness_set.py` 的运维侧扩展（不新增服务端接口）

- 根配置序列链字段：`root_config_sequence` 与 `previous_root_config_sha256` 必须成对出现；序列必须为正整数（拒绝布尔/0/负数/字符串）；序列 1 时前序摘要必须为 `null`，序列 >1 时必须为 64 位小写十六进制前序配置 `config_sha256`。缺失链字段的旧配置仍合法并加载为 `chained=false`、`config_sequence=0`、`previous_config_sha256=null`。
- 持久化防回滚状态：状态文件固定字段 `state_version=1`、`state_type="frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_config_signature_root_config_state"`、`root_config_sequence`、`root_config_sha256`、`active_key_id`、`updated_at` 与 `state_sha256` 自哈希；加载时严格校验字段/类型/时间/自哈希，篡改或缺失拒绝。状态推进在跨进程锁内原子写入并 fsync；序列 1 无状态记录为 `initial`，同序列同摘要/同 active 根钥为 `idempotent` 且不改写文件，同序列不同配置为分叉失败，序列回退为回滚失败，序列跳跃或 `previous_root_config_sha256` 与持久化摘要不一致均失败关闭；失败时状态文件保持不变。
- 接收端参数与可观测：新增 `--witness-set-policy-trust-bundle-trust-root-state <json>`，必须与 `--witness-set-policy-trust-bundle-trust-root-config`、`--witness-set-policy-trust-bundle-trust-config` 及对应签名/根校验链同时使用；未链式配置搭配状态文件在启动期失败关闭。`GET /healthz` 顶层与 `witness_set_policy_trust_bundle` 对象新增 `trust_root_config_chained`、`trust_root_config_sequence`、`trust_root_config_previous_sha256`、`trust_root_state_configured`、`trust_root_state_sequence`、`trust_root_state_updated`、`trust_root_config_transition` 与状态文件/摘要字段；启动 listening JSON 回显 `witness_set_policy_trust_bundle_trust_root_state`。
- 离线核验扩展：`scripts/verify_monitor_alert_checkpoint_witness_set.py` 新增 `--policy-trust-bundle-trust-root-state <json>`（要求 `--policy-trust-bundle-trust-root-config`），报告新增 `policy_trust_bundle_trust_root_config_chained`、`..._sequence`、`..._previous_sha256`、`policy_trust_bundle_trust_root_state_checked`、`..._state_sequence`、`..._state_sha256`、`policy_trust_bundle_trust_root_config_transition`、`..._transition_valid`、`policy_trust_bundle_trust_root_config_state_report` 与 `policy_trust_bundle_trust_root_config_state_file`；链式配置或传入状态文件时，回滚/分叉/跳号/前序摘要失配使 `valid=false` 并退出码 1，参数缺失/冲突或状态文件缺失/结构非法退出码 2，成功退出码 0。
- 兼容与边界：旧式未链接根配置继续按原逻辑工作（`transition_valid=false` 但不因链校验阻断）；未链接配置不能搭配状态文件。状态文件本身依赖文件系统 ACL 与安全分发，本地机制仍无法发现同时替换根配置、签名、状态文件与公钥的攻击，需继续依赖外部透明日志、时间戳或离线钉扎。服务端接口、REST/MCP、归档、审计证据包与规则行为不变。

### 5.55 信任根签名根公钥策略配置与严格 active 校验（v0.5.55）

`scripts/monitor_alert_receiver.py` 与 `scripts/verify_monitor_alert_checkpoint_witness_set.py` 的运维侧扩展（不新增服务端接口）

- 根公钥策略配置文档：字段固定为 `root_config_version=1`、`root_config_type="frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_config_signature_root_config"`、`active_key_id` 与 `keys`（1–64 项）；每个条目固定 `key_id`、`public_key_file`、`status`（`active` / `previous_public_only` / `revoked`），`revoked` 条目必须提供 ISO UTC `revoked_at` 与可选 `revocation_reason`（长度 ≤256、无首尾空白），非 `revoked` 条目禁止出现这两个字段；必须恰好一个 `active` 条目且与 `active_key_id` 一致，重复 `key_id`、未知状态、字段缺失/多余均拒绝。`public_key_file` 相对路径按配置文件所在目录解析，加载时校验实际公钥 ID 与 `key_id` 一致。
- 摘要绑定与状态语义：加载结果输出 `config_sha256` 作为根配置策略摘要，并报告 `key_count`、`active_key_count`、`previous_key_count`、`revoked_key_count` 与排序后的 `key_ids`。验签时 `active` 通过；`previous_public_only` 在默认模式下兼容通过但 `signer_root_active=false`，开启严格模式后失败关闭（`signer root key is not active`）；`revoked` 即使签名密码学有效也始终失败关闭（`signer root key revoked`）；未知根钥维持 `untrusted`。
- 接收端参数与可观测：新增 `--witness-set-policy-trust-bundle-trust-root-config <json>` 与 `--require-active-witness-set-policy-trust-bundle-trust-root`；前者与旧式 `--witness-set-policy-trust-bundle-trust-root-public-key` 互斥，且要求 `--witness-set-policy-trust-bundle-trust-config` 与对应 `--witness-set-policy-trust-bundle-trust-config-signature`；严格模式要求存在根公钥或根配置来源。`GET /healthz` 顶层新增 `witness_set_policy_trust_bundle_trust_root_trust_mode`、`..._trust_root_config_sha256`、`..._active_trust_root_key_id`、`..._trust_root_status`、`..._trust_root_signer_active`、`..._require_active_trust_root`、`..._trust_root_active_key_count`、`..._trust_root_previous_key_count`、`..._trust_root_revoked_key_count`；对象 `witness_set_policy_trust_bundle` 同步增加 `trust_root_trust_mode`、`trust_root_config_sha256`、`active_trust_root_key_id`、`trust_root_status`、`trust_root_signer_active`、`require_active_trust_root`、`trust_root_active_key_count`、`trust_root_previous_key_count`、`trust_root_revoked_key_count`；启动 listening JSON 增加根配置路径与严格模式标志。
- 离线核验扩展：`scripts/verify_monitor_alert_checkpoint_witness_set.py` 新增 `--policy-trust-bundle-trust-root-config <json>`、`--require-active-policy-trust-bundle-trust-root`（与旧式 `--policy-trust-bundle-trust-root-public-key` 互斥），报告新增 `policy_trust_bundle_trust_root_pinning_mode`、`policy_trust_bundle_trust_root_config_sha256`、`policy_trust_bundle_active_trust_root_key_id`、`policy_trust_bundle_trust_root_status`、`policy_trust_bundle_trust_root_signer_active`、`policy_trust_bundle_trust_root_signer_revoked`、`require_active_policy_trust_bundle_trust_root`、`policy_trust_bundle_trust_root_active_key_count`、`policy_trust_bundle_trust_root_previous_key_count`、`policy_trust_bundle_trust_root_revoked_key_count` 与 `policy_trust_bundle_trust_root_config_file`；根配置模式与旧式根公钥列表互斥，参数冲突/缺失或配置结构非法退出码 2，验签/状态/摘要失配退出码 1，成功退出码 0。
- 兼容与边界：旧式根公钥路径列表保持兼容，全部根公钥视为 `active`（`root_trust_mode=public_keys`、`active_key_id=null`）。根配置本身不替代信任根离线签名，仍需通过安全通道分发并受文件系统 ACL 保护；本地机制无法发现同时替换信任根文件、签名、根配置与状态的攻击，需继续依赖外部透明日志、时间戳或离线钉扎。服务端接口、REST/MCP、归档、审计证据包与规则行为不变。

### 5.54 信任根文件 Ed25519 离线签名与钉扎根公钥（v0.5.54）

`scripts/monitor_alert_receiver.py`、`scripts/verify_monitor_alert_checkpoint_witness_set.py` 与 `scripts/sign_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_config.py` 的运维侧扩展（不新增服务端接口）

- 信任根离线签名文档：字段固定为 `signature_version=1`、`signature_type="frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_config_signature"`、`trust_config_sha256`（信任根规范 SHA-256）、`signer_key_id`、`signature_algorithm="ed25519"`、`signature`（64 字节 Ed25519 签名 Base64）；签名载荷为除 `signature` 外字段的规范 JSON，任何摘要、签名者 ID、版本或类型篡改都会使验签失败。
- 钉扎根公钥：`--witness-set-policy-trust-bundle-trust-root-public-key`（接收端）与 `--policy-trust-bundle-trust-root-public-key`（离线核验）可重复传入 1–64 个 Ed25519 公钥 PEM 路径，加载时计算实际公钥 ID 并拒绝重复 ID；签名文档的 `signer_key_id` 必须命中某个钉扎根公钥，否则按 untrusted 失败关闭；多根公钥用于根密钥轮换。
- 接收端参数与可观测：新增 `--witness-set-policy-trust-bundle-trust-config-signature <json>`、可重复 `--witness-set-policy-trust-bundle-trust-root-public-key <pem>` 与 `--require-signed-witness-set-policy-trust-bundle-trust-config`；签名与根公钥必须成对出现，且都要求使用 `--witness-set-policy-trust-bundle-trust-config` 模式，不能与单公钥模式混用；`GET /healthz` 新增 `witness_set_policy_trust_bundle_trust_config_signed`、`..._signature_required`、`..._signer_key_id`、`..._signature_sha256`、`..._trust_root_key_count`、`..._trust_root_key_ids`，对象 `witness_set_policy_trust_bundle` 同步增加 `trust_config_signature_configured/required/valid/trusted`、`trust_config_signer_key_id`、`trust_config_signature_sha256`、`trust_config_signature_trust_config_sha256_matches`、`trust_root_key_count`、`trust_root_key_ids`；启动 listening JSON 增加签名字段、根公钥路径列表与 require 标志。
- 离线核验扩展：`scripts/verify_monitor_alert_checkpoint_witness_set.py` 新增 `--policy-trust-bundle-trust-config-signature <json>`、可重复 `--policy-trust-bundle-trust-root-public-key <pem>` 与 `--require-signed-policy-trust-bundle-trust-config`；报告新增 `policy_trust_bundle_trust_config_signature_configured/required/valid/trusted/signer_key_id/sha256/trust_config_sha256_matches`、`policy_trust_bundle_trust_config_trust_root_key_count/ids`、`policy_trust_bundle_trust_config_signature_report`、`policy_trust_bundle_trust_config_signature_file` 与 `policy_trust_bundle_trust_root_public_key_ids`；参数冲突/缺失或签名文档结构非法退出码 2，验签/摘要/信任失配退出码 1，成功退出码 0。
- 兼容与边界：未启用 require 且未提供签名材料时，信任根保持未签名兼容模式并在报告中标记 `configured=false`；签名与根公钥仍需经安全通道分发并受文件系统 ACL 保护，根公钥吊销/轮换需通过替换钉扎根公钥列表完成，本地机制无法发现同时替换信任根、签名、钉扎根公钥与状态的攻击，需继续依赖外部透明日志、时间戳或离线钉扎。服务端接口、REST/MCP、归档、审计证据包与规则行为不变。

### 5.53 信任集信封签名密钥多公钥信任根与轮换吊销（v0.5.53）

`scripts/monitor_alert_receiver.py` 与 `scripts/verify_monitor_alert_checkpoint_witness_set.py` 的运维侧扩展（不新增服务端接口）

- 信封签名信任根：JSON 字段固定为 `trust_config_version=1`、`trust_config_type="frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_config"`、`active_key_id` 与 `keys`（非空、最多 64 项）；每项 `key_id`、`public_key_file`、`status` 为 `active`/`previous_public_only`/`revoked`，`revoked` 必填 `revoked_at`（ISO-8601 UTC）、可选 `revocation_reason`（≤256 字符且无首尾空白），非吊销项禁止携带这两字段；必须恰好一个 `active` 且与 `active_key_id` 一致，`key_id` 不重复，加载公钥后逐一核对实际公钥 ID；信任根自身摘要记为 `config_sha256`。
- 轮换与吊销语义：`active` 签名信封通过且接收端可启动；`previous_public_only` 仅离线兼容验签，接收端因要求 active 启动失败关闭，离线加 `--require-active-policy-trust-bundle-signer` 也失败；`revoked` 与未出现在信任根中的签名者一律失败关闭（吊销错误附带原因）；信封篡改、`trust_config_sha256` 与策略信任集不一致、ID/序列期望不符均失败；以上失败均不写入或污染 `bundle_sequence` 状态，且在信任根模式下防回滚（低序列）与同序列分叉检测继续生效。
- 接收端参数与可观测：`--witness-set-policy-trust-bundle-trust-config <json>` 与 `--witness-set-policy-trust-bundle-public-key` 互斥，仍需 `--witness-set-policy`、`--witness-set-policy-trust-config` 与 `--witness-set-policy-trust-bundle`；`GET /healthz` 新增 `witness_set_policy_trust_bundle_trust_mode`（`single_key` 或 `trust_config`）、`witness_set_policy_trust_bundle_signer_trust_config_sha256`、`witness_set_policy_trust_bundle_active_key_id`、`witness_set_policy_trust_bundle_signer_status`，对象 `witness_set_policy_trust_bundle` 同步增加 `trust_mode`、`signer_trust_config_sha256`、`active_key_id`、`trusted_key_count`、`previous_key_count`、`revoked_key_count`、`signer_status`；启动 listening JSON 增加 `witness_set_policy_trust_bundle_trust_config`。单公钥钉扎模式全部旧字段与行为兼容。
- 离线核验扩展：`scripts/verify_monitor_alert_checkpoint_witness_set.py` 新增 `--policy-trust-bundle-trust-config <json>` 与 `--require-active-policy-trust-bundle-signer`；报告新增 `policy_trust_bundle_trust_configured`、`policy_trust_bundle_trust_mode`、`policy_trust_bundle_signer_trust_config_sha256`、`policy_trust_bundle_active_key_id`、`policy_trust_bundle_signer_status`、`policy_trust_bundle_signer_trusted`、`policy_trust_bundle_signer_active`、`policy_trust_bundle_signer_revoked`、`require_active_policy_trust_bundle_signer` 与 `policy_trust_bundle_trust_config_file`，并在 `policy_trust_bundle` 明细内给出同名字段；参数冲突/缺失或信任根非法退出码 2，验签/状态/期望失配退出码 1，成功退出码 0。
- 边界：信任根解决了信封签名公钥多版本轮换与吊销判定，但信任根文件自身、策略信任集、状态文件与各公钥仍依赖外部安全分发与访问控制；若攻击者能同时替换信任根、信封、信任集与状态且未被外部钉扎，仍超出本地机制可发现范围，需继续外送透明日志、第三方时间戳或离线钉扎。服务端接口、REST/MCP、归档、审计证据包与规则行为不变。

### 5.52 多见证策略签名密钥信任集离线签名信封与序列防回滚（v0.5.52）

`scripts/monitor_alert_receiver.py`、`scripts/verify_monitor_alert_checkpoint_witness_set.py` 与新增 `scripts/sign_monitor_alert_checkpoint_witness_set_policy_trust_bundle.py` 的运维侧扩展（不新增服务端接口）

- 信任集离线签名信封：JSON 字段固定为 `bundle_version=1`、`bundle_type="frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle"`、`bundle_id`（非空、≤256 字符）、`bundle_sequence`（正整数）、`issued_at`（ISO-8601 UTC）、`trust_config_sha256`（64 位十六进制）、`signer_key_id`、`signature_algorithm="ed25519"`、`signature`（base64 64 字节）；Ed25519 签名覆盖除 `signature` 外的规范化 JSON，信封摘要 `bundle_sha256` 覆盖完整信封（含签名）。
- 接收端验签与序列防回滚：`--witness-set-policy-trust-bundle <json>` 必须配合 `--witness-set-policy-trust-config`、`--witness-set-policy-trust-bundle-public-key`（及策略/见证集配置）；启动时校验签名者密钥 ID、签名、`trust_config_sha256` 与信任集一致；持久化 `bundle_sequence`、`bundle_sha256`、`bundle_id`、`trust_config_sha256` 与 `state_sha256`，低序列报 `rollback detected`、同序列不同信封报 `fork`、同序列同信封幂等；失败关闭且不写入/污染状态。
- 健康与启动字段：`GET /healthz` 新增 `witness_set_policy_trust_bundle_configured`、`witness_set_policy_trust_bundle_valid`、`witness_set_policy_trust_bundle_id`、`witness_set_policy_trust_bundle_sequence`、`witness_set_policy_trust_bundle_sha256`、`witness_set_policy_trust_bundle_trust_config_sha256`、`witness_set_policy_trust_bundle_signer_key_id`、`witness_set_policy_trust_bundle_state_file`、`witness_set_policy_trust_bundle_state_sequence`、`witness_set_policy_trust_bundle_state_updated` 与对象 `witness_set_policy_trust_bundle`；启动 listening JSON 增加 `witness_set_policy_trust_bundle_config`、`witness_set_policy_trust_bundle_public_key` 与 `witness_set_policy_trust_bundle`。未提供信封参数时保持 v0.5.51 信任集模式兼容。
- 离线核验扩展：`scripts/verify_monitor_alert_checkpoint_witness_set.py` 新增 `--policy-trust-bundle <json>`、`--policy-trust-bundle-public-key <pem>`、`--expect-policy-trust-bundle-id <id>` 与 `--expect-policy-trust-bundle-sequence <n>`；报告新增 `policy_trust_bundle_configured`、`policy_trust_bundle_valid`、`policy_trust_bundle_id`、`policy_trust_bundle_sequence`、`policy_trust_bundle_sha256`、`policy_trust_bundle_trust_config_sha256`、`policy_trust_bundle_trust_config_sha256_matches`、`policy_trust_bundle_signer_key_id`、`policy_trust_bundle_signature_valid`、`policy_trust_bundle_signer_key_id_matches`、`policy_trust_bundle_file`、`policy_trust_bundle_public_key_id`、期望值与 `policy_trust_bundle` 明细；参数冲突/缺失或信封非法退出码 2，验签/摘要/期望失配退出码 1，成功退出码 0。
- 边界：离线签名信封保护信任集分发完整性与序列防回滚，但信封签名密钥、信任集文件、状态文件与公钥仍需外部保护；若攻击者能同时替换信封、信任集与状态且未被外部钉扎，仍超出本地机制可发现范围，需继续外送透明日志、第三方时间戳或离线钉扎。服务端接口、REST/MCP、归档、审计证据包与规则行为不变。

### 5.51 多见证策略签名密钥轮换与吊销信任集（v0.5.51）

`scripts/monitor_alert_receiver.py`、`scripts/verify_monitor_alert_checkpoint_witness_set.py` 的运维侧扩展（不新增服务端接口）

- 策略签名密钥信任集：JSON 字段固定为 `trust_config_version=1`、`trust_config_type="frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_config"`、`active_key_id`、`keys`；`keys` 为 1–64 个条目的非空列表，条目字段为 `key_id`、`public_key_file`、`status`（`active`/`previous_public_only`/`revoked`），`revoked` 条目必须提供 ISO-8601 UTC `revoked_at` 与可选非空 `revocation_reason`（≤256 字符、无首尾空白），非吊销条目禁止携带吊销字段；必须且仅有一个 `active` 条目并与 `active_key_id` 一致；公钥文件相对信任集目录解析，加载时校验 Ed25519 公钥推导的 `key_id` 与条目一致，并计算规范文档摘要 `trust_config_sha256`。
- 接收端轮换/吊销：`--witness-set-policy-trust-config <json>` 与 `--witness-set-policy-public-key` 互斥，必须配合 `--witness-set-policy` 与 `--witness-set-config`；启动时只接受当前 `active` 密钥签名的策略，`previous_public_only`（`signer is not active`）、`revoked`（`signer revoked`）与未知密钥（`signer is not trusted`）均退出码 2 失败关闭，并继续沿用策略序列防回滚/同序列分叉与状态文件完整性校验；轮换通过更新信任集将旧 `active` 降为 `previous_public_only` 或 `revoked`、指定新 `active_key_id` 并配合更高序列策略完成。
- 健康与启动字段：`GET /healthz` 新增 `witness_set_policy_trust_mode`（`trust_config` 或 `single_key`）、`witness_set_policy_active_key_id`、`witness_set_policy_trust_config_sha256`、`witness_set_policy_signer_status`；`witness_set_policy` 摘要新增 `trust_mode`、`active_key_id`、`trust_config_sha256`、`trusted_key_count`、`previous_key_count`、`revoked_key_count`、`signer_status`；启动 listening JSON 增加 `witness_set_policy_trust_config`。未提供信任集参数时保持 v0.5.50 单公钥模式兼容。
- 离线核验扩展：`scripts/verify_monitor_alert_checkpoint_witness_set.py` 新增 `--policy-trust-config <json>`（与 `--policy-public-key` 互斥）与 `--require-active-policy-signer`（需配合 `--policy-trust-config`）；默认接受 `active` 或 `previous_public_only` 签名，`revoked`/未知密钥失败关闭；`--require-active-policy-signer` 时仅 `active` 可通过；报告新增 `policy_trust_configured`、`policy_trust_config_sha256`、`policy_signer_status`、`policy_signer_trusted`、`policy_signer_active`、`policy_signer_revoked`、`require_active_policy_signer`、`policy_trust_config_file`，并保留 `policy` 明细；参数冲突/缺失或信任集非法退出码 2，验签或状态失败退出码 1，成功退出码 0。
- 边界：信任集解决策略签名密钥轮换、历史公钥只验签与吊销失败关闭问题，仍需保护信任集文件、策略状态文件与公钥文件来源完整性；若攻击者能同时替换信任集与策略状态且未被外部钉扎，仍超出本地机制可发现范围，需继续外送透明日志、第三方时间戳或离线钉扎。服务端接口、REST/MCP、归档、审计证据包与规则行为不变。

### 5.50 告警接收多见证集合策略签名与序列防降级（v0.5.50）

`scripts/monitor_alert_receiver.py`、`scripts/sign_monitor_alert_checkpoint_witness_set.py`、`scripts/verify_monitor_alert_checkpoint_witness_set.py` 的运维侧扩展（不新增服务端接口）

- 策略签发：`scripts/sign_monitor_alert_checkpoint_witness_set.py --config <witness-set.json> --private-key <policy-priv.pem> --policy-id <id> --sequence <N> [--issued-at <iso-utc>] [--out <json>]`。签发前先按严格多数法定人数校验配置，输出固定字段策略信封：`policy_version=1`、`policy_type="frame_pilot_monitor_alert_checkpoint_witness_set_policy"`、`policy_id`、`policy_sequence`（正整数）、`issued_at`、`config_sha256`（配置文档规范 JSON SHA-256）、`signer_key_id`、`signature_algorithm="ed25519"`、`signature`（Ed25519 对除 `signature` 外规范 JSON 的签名，base64 64 字节）。
- 接收端启动校验：`--witness-set-policy <json>` 与 `--witness-set-policy-public-key <pem>` 必须成对出现且仅可与 `--witness-set-config` 配合；启动时先验证策略结构、Ed25519 签名、`signer_key_id`、`config_sha256` 与当前见证集配置一致，任何不符均退出码 2 失败关闭，且不向见证服务发包。
- 策略序列防降级：`--witness-set-policy-state <json>` 可选，默认 `<ledger>.witness-set-policy-state.json`；首次启动原子写入状态（含 `state_sha256` 完整性校验），后续启动要求策略序列单调不减：低于持久化序列报 `witness set policy rollback detected: policy sequence X < persisted sequence Y`，同序列但策略摘要/`policy_id`/配置摘要不同报 `witness set policy fork at persisted sequence N`；高序列原子推进状态；状态文件损坏或摘要不符失败关闭。
- 健康与启动字段：`GET /healthz` 新增 `witness_set_policy_configured`、`witness_set_policy_valid`、`witness_set_policy_id`、`witness_set_policy_sequence`、`witness_set_policy_sha256`、`witness_set_policy_config_sha256`、`witness_set_policy_signer_key_id`、`witness_set_policy_state_file`、`witness_set_policy_state_sequence`、`witness_set_policy_state_updated` 与 `witness_set_policy` 对象；启动 listening JSON 同步输出 `witness_set_policy`。未提供策略参数时保持 v0.5.49 行为与字段兼容。
- 离线核验扩展：`scripts/verify_monitor_alert_checkpoint_witness_set.py` 增加可选 `--policy <json>`、`--policy-public-key <pem>`、`--expect-policy-id <id>`、`--expect-policy-sequence <N>`；策略公钥/期望参数依赖策略参数，参数不配套退出码 2；策略签名、`signer_key_id` 或配置摘要失配退出码 1，并输出 `policy_configured`、`policy_valid`、`policy_id`、`policy_sequence`、`policy_sha256`、`policy_signature_valid`、`policy_signer_key_id_matches`、`policy_config_sha256_matches`、`policy` 明细。
- 边界：策略签名解决配置文件与法定人数阈值被篡改或回滚到旧合法策略的问题，仍需保护策略私钥、策略公钥钉扎来源与策略状态文件写权限；若攻击者同时控制接收端状态文件与未过期的更高序列合法策略，仍超出本地机制可发现范围，需继续外送透明日志、第三方时间戳或离线钉扎。服务端接口、REST/MCP、归档、审计证据包与规则行为不变。

### 5.49 告警接收检查点多见证法定人数与见证集离线核验（v0.5.49）

`scripts/monitor_alert_receiver.py`、`scripts/monitor_alert_checkpoint_witness.py`、`scripts/verify_monitor_alert_checkpoint_witness_set.py` 的运维侧扩展（不新增服务端接口）

- 多见证配置：`--witness-set-config <json>`，结构固定为 `witness_set_version=1`、`witness_set_type="frame_pilot_monitor_alert_checkpoint_witness_set"`、`quorum`、`witnesses`；每项见证必填 `witness_id`、`url`、`public_key_file`，可选 `token_env`、`timeout`、`bootstrap`。至少 2 个见证，`quorum` 必须为整数且 `quorum * 2 > len(witnesses)`（严格多数），`witness_id`、见证公钥 key_id 与 URL 各自唯一，`public_key_file` 相对配置文件目录解析；与旧单见证 `--witness-url/--witness-public-key/--witness-id` 参数互斥。
- 法定人数同步：启动、`GET /healthz` 与每次 `POST /v1/alert` 对全部见证逐一 GET 最新回执并验证结构、Ed25519 签名、`receipt_sha256`、`witness_id`、`witness_key_id` 与接收方 `receiver_key_id`。任一有效见证报告 `rolled_back`（本地记录数小于见证锚点）或 `forked`（同记录数但计数/链头不一致）立即失败关闭（启动退出码 2 / 健康与请求 HTTP 500），不让其他见证的法定人数掩盖分叉或回滚。允许最多 `total - quorum` 个见证不可达或无锚点（记录进 `witness_errors`）；`recover=True` 时对空账本、显式 `bootstrap` 或本地严格领先的见证执行 POST 前向补锚；精确同步数不足 `quorum` 时抛出 `checkpoint witness quorum not met` 并失败关闭。
- 回执缓存：`--witness-receipt-dir <dir>`（仅允许与 `--witness-set-config` 配合）把本轮已同步见证的签名回执以 `witness-receipt-<两位序号>-<消毒witness_id>.json` 原子写入（临时文件 + fsync + `os.replace`），并删除本轮未同步见证遗留的 `witness-receipt-*.json`，避免离线核验误用陈旧回执。
- 响应字段：`GET /healthz` 新增 `witness_mode`（`quorum`/`single`/`disabled`）、`witness_quorum`、`witness_total`、`witness_synced`、`witness_receipts`、`witness_errors`；`POST /v1/alert` 响应新增 `witness_mode`、`witness_quorum`、`witness_total`、`witness_synced`、`witness_receipts`。v0.5.48 单见证字段与行为保持兼容。
- 离线见证集核验：`scripts/verify_monitor_alert_checkpoint_witness_set.py --config <json> --receipts-dir <dir> [--receiver-public-key <receiver-pub-pem> --checkpoint <json>] [--out <json>]`。逐份校验回执结构/签名/摘要/witness_id/key_id，拒绝未知或重复 witness_id，所有有效回执必须绑定同一检查点快照且有效见证数达到 `quorum`；可选核对接收方检查点签名及其与所有有效回执完全一致。退出码 0 全部通过、1 校验/绑定/快照一致性/法定人数/检查点不一致、2 配置/回执目录/回执结构/公钥/检查点结构非法；输出 `valid`、`quorum_met`、`quorum`、`witness_total`、`valid_witnesses`、`missing_witnesses`、`snapshot_consistent`、`checkpoint_valid`、`checkpoint_matches_receipts`、`receipts` 明细与 `errors`。
- 边界：多见证仍部署在独立信任域并限制配置/状态/回执目录写权限；若攻击者同时篡改法定人数以上见证与接收端状态仍超出本地机制可发现范围，需继续外送透明日志、第三方时间戳或离线钉扎。服务端接口、REST/MCP、归档、审计证据包与规则行为不变。

### 5.48 告警接收检查点独立见证与成对回滚/分叉失败关闭（v0.5.48）

`scripts/monitor_alert_checkpoint_witness.py`、`scripts/monitor_alert_receiver.py`、`scripts/verify_monitor_alert_checkpoint_witness.py` 的运维侧扩展（不新增服务端接口）

- 独立见证服务：`scripts/monitor_alert_checkpoint_witness.py --listen 127.0.0.1:18448 --witness-id <id> --witness-key <pem> --receiver-public-key <receiver-checkpoint-pub-pem> --state <state.json> [--bearer-token <token>]`。`POST /v1/anchor` 仅接受钉扎接收方公钥验签通过的接收检查点；本地状态保存 `state_version=1`、`state_type="frame_pilot_monitor_alert_checkpoint_witness_state"`、`witness_id`、`witness_key_id`、`receiver_key_id`、`witness_seq`、`latest_receipt` 与 `state_sha256`，每次接受新锚点后 `witness_seq` 严格 +1 并原子落盘。相同检查点重复提交返回 200 原回执；同记录数同快照但重新签名的检查点允许签发新回执；记录数少于已锚定值返回 409 rollback，同记录数但计数/链头不同返回 409 fork。`GET /v1/anchor` 返回最新见证回执（无锚点返回 404），`GET /healthz` 返回见证身份、`witness_seq`、锚定记录数/链头/摘要与状态摘要。
- 见证回执：`receipt_version=1`、`receipt_type="frame_pilot_monitor_alert_checkpoint_witness_receipt"`，字段包括 `witness_id`、`witness_key_id`、`witness_seq`、`witnessed_at`、`receiver_key_id`、`checkpoint_sha256`、`checkpoint_records`、`checkpoint_last_seq`、`checkpoint_accepted`、`checkpoint_duplicates`、`checkpoint_head_hash`、`checkpoint_updated_at`、`receipt_sha256`、`signature_algorithm="ed25519"` 与 `signature`；`receipt_sha256` 为除自身与 `signature` 外规范 JSON 的 SHA-256，签名覆盖除 `signature` 外全部字段。
- 接收服务接入：`scripts/monitor_alert_receiver.py` 新增 `--witness-url`、`--witness-public-key`、`--witness-id`、`--witness-token`（默认 `FRAMEPILOT_CHECKPOINT_WITNESS_TOKEN`）、`--witness-timeout`、`--witness-bootstrap`。启用见证后，启动/健康检查/请求期均在本地账本与签名检查点校验后向见证服务核对：空账本启动自动登记 0 记录检查点；本地记录数少于见证锚点（成对回滚）、同记录数但快照不一致（分叉）、见证回执验签/身份/摘要错误、见证不可达，或非空旧账本见证无锚点且未显式 `--witness-bootstrap` 时全部失败关闭（启动退出码 2，健康检查/请求 500）。仅当本地检查点严格领先见证锚点且本地已通过账本前缀校验时，恢复/写后路径允许前向补锚。`POST /v1/alert` 在账本 fsync 与检查点原子写完成后同步锚定见证服务。`GET /healthz` 增加 `witness_configured`、`witness_valid`、`witness_url`、`witness_id`、`witness_key_id`、`witness_seq`、`witnessed_at`、`witness_checkpoint_records`、`witness_checkpoint_head_hash`、`witness_checkpoint_sha256`、`witness_receipt_sha256`，`POST /v1/alert` 响应增加 `witness_configured`、`witness_valid`、`witness_id`、`witness_key_id`、`witness_seq`、`witness_receipt_sha256`、`witness_checkpoint_sha256`。
- 离线核验：`scripts/verify_monitor_alert_checkpoint_witness.py --receipt <json> --public-key <witness-pub-pem> --witness-id <id> [--receiver-public-key <receiver-pub-pem> --checkpoint <json>] [--out <json>]`；结构或公钥非法退出码 2，签名/摘要/key_id/witness_id 或检查点不一致退出码 1，全部有效退出码 0；输出 `signature_valid`、`receipt_sha256_matches`、`key_id_matches`、`witness_id_matches`、`receiver_key_id_matches`、`witness_seq`、`checkpoint_records`、`checkpoint_head_hash`、`checkpoint_sha256`、`checkpoint_valid`、`checkpoint_matches_witness` 等字段。
- 边界：见证服务必须部署在接收服务之外的主机或独立信任域并限制其状态文件与管理面访问，才能抵御同时对接收账本与检查点的成对回滚；若攻击者同时回滚接收端与见证端全部状态，仅靠这两个本地服务仍无法发现，需将见证锚点进一步外送透明日志、第三方时间戳或离线钉扎。服务端接口、REST/MCP、归档、审计证据包与规则行为不变。

### 5.47 接收账本 Ed25519 签名检查点与防截断/替换校验（v0.5.47）

`scripts/monitor_alert_receiver.py`、`scripts/verify_monitor_alert_receipt.py` 的运维侧扩展（不新增服务端接口）

- 签名检查点：接收服务每次落账后由接收方 Ed25519 私钥（`--receipt-key`）签发账本检查点，默认 `<ledger>.checkpoint.json`，可用 `--checkpoint` 指定；字段固定为 `checkpoint_version=1`、`checkpoint_type="frame_pilot_monitor_alert_receiver_checkpoint"`、`records`、`last_seq`、`accepted`、`duplicates`、`head_hash`、`updated_at`、`receiver_key_id`、`checkpoint_sha256` 与 `signature`（`signature_algorithm=ed25519`）。`records=0` 时 `head_hash` 为 64 个 0，`last_seq=records` 且 `accepted+duplicates=records`。
- 防截断/替换与崩溃恢复：启动及每次请求在文件锁内校验账本链与检查点签名/摘要/key_id；检查点与账本完全一致才继续。空账本无检查点时启动创建 0 记录检查点；非空账本缺检查点、账本记录数小于检查点（截断/删除）、记录数相等但计数或链头不同、或检查点不是账本前缀（分叉/替换）均失败关闭（启动退出码 2 或请求/健康检查 500）。仅当账本记录数大于检查点且旧检查点恰为账本合法前缀（账本已落盘、检查点尚未更新的崩溃窗口）时，启动或请求期允许按当前账本头前向重签检查点。
- 原子落盘与可观测：账本 fsync 追加后再以临时文件 + fsync + `os.replace` 原子写检查点；`GET /healthz` 增加 `checkpoint_valid`、`checkpoint_records`、`checkpoint_last_seq`、`checkpoint_head_hash`、`checkpoint_sha256`、`checkpoint_file`，`POST /v1/alert` 响应增加 `checkpoint_head_hash` 与 `checkpoint_sha256`；检查点校验或写入失败返回 500。
- 迁移与离线核验：新增 `--init-checkpoint` 为已有账本校验并一次性补签检查点（可省略 `--public-key`），对不一致/被截断账本拒绝覆盖；`scripts/verify_monitor_alert_receipt.py` 新增可选 `--checkpoint`，结构非法退出码 2，验签/摘要/key_id 失败退出码 1，与 `--ledger` 同用时要求检查点与账本完全一致，输出 `checkpoint_valid`、`checkpoint_signature_valid`、`checkpoint_key_id_matches`、`checkpoint_sha256_matches`、`checkpoint_ledger_matches`、`checkpoint_records`、`checkpoint_last_seq`、`checkpoint_head_hash` 等字段。
- 边界：检查点与账本同目录存储，用于检出账本截断/改写/分叉与部分崩溃窗口；若攻击者同时回滚账本与检查点到同一历史版本，仍需依赖外部见证或独立归档锚定。服务端接口、REST/MCP、归档、审计证据包与规则行为不变。

### 5.46 透明日志监控告警接收服务、幂等去重与签名回执（v0.5.46）

`scripts/monitor_alert_receiver.py`、`scripts/verify_monitor_alert_receipt.py` 的运维侧扩展（不新增服务端接口）

- 接收服务：`POST /v1/alert` 接收监控告警签名信封，`GET /healthz` 返回服务版本、账本记录/已接受/重复计数与链头哈希。启动参数 `--listen`（默认 `127.0.0.1:18446`）、`--public-key`、`--receipt-key`、`--ledger`，可选 `--receipt-dir`、`--bearer-token`（默认 `FRAMEPILOT_ALERT_RECEIVER_TOKEN`）、`--max-body-bytes`（默认 1048576）与 `--lock-timeout`。
- 校验与拒绝：要求 `Content-Type: application/json`、`X-FramePilot-Alert-Key-Id` 与 `X-FramePilot-Alert-SHA256` 与已验签信封一致；JSON 非法/信封结构非法/缺头返回 400，Bearer 缺失或错误返回 401，路径不存在返回 404，方法不允许返回 405，请求体过大返回 413，Content-Type 错误返回 415，签名/摘要/key_id/头绑定失败返回 422，持久化失败返回 500；拒绝请求不写账本。
- 幂等与签名回执：按 `alert_sha256` 去重，首次接收返回 201（`disposition=accepted`），相同告警再次投递返回 200（`disposition=duplicate`）；响应含 `receipt_version=1`、`receipt_type="frame_pilot_monitor_alert_receipt"` 的 Ed25519 接收回执，绑定 `disposition`、`alert_sha256`、`envelope_sha256`、`sender_key_id`、`exit_code`、`log_id`、`received_at`、`receiver_key_id`、`receipt_sha256` 与 `signature`；`receipt_sha256` 为除 `receipt_sha256`/`signature` 外字段规范 JSON 的 SHA-256，`signature` 覆盖除 `signature` 外全部字段。
- 防篡改账本：每次接收（含 duplicate）写入只追加 JSONL，字段固定为 `record_version=1`、`record_type="frame_pilot_monitor_alert_receiver_ledger_record"`、`ledger_seq`、`recorded_at`、`disposition`、`alert_sha256`、`envelope_sha256`、`sender_key_id`、`exit_code`、`log_id`、`receipt_sha256`、`prev_hash`、`record_hash`；`prev_hash` 首条为 64 个 0，后续链接前条 `record_hash`，`record_hash` 为除自身外规范 JSON 的 SHA-256。启动与每请求校验结构、序号连续、链头链接、摘要匹配及先 accepted 后 duplicate 语义，坏账本失败关闭退出码 2 或请求返回 500。
- 离线验签：新增 `scripts/verify_monitor_alert_receipt.py`，参数 `--receipt`、`--public-key`，可选 `--envelope`（校验回执与原始告警信封的 alert_sha256/envelope_sha256/sender_key_id/exit_code/log_id 绑定）、`--ledger`（校验账本链且回执存在于账本、字段一致）、`--expect-alert-sha256`、`--expect-disposition`、`--out`；退出码 0 有效/1 验签、摘要、绑定、期望值或账本校验失败/2 输入结构或公钥非法。
- 边界：接收端仍是单进程 `ThreadingHTTPServer` 参考实现，依赖本机账本文件锁保证同机并发幂等；未内置多节点共享去重存储、高可用负载均衡、mTLS/自定义 CA 或账本外部锚定；接收回执是收件确认，不改变监控发送端 2xx 即视为送达的语义。服务端接口、REST/MCP、归档、审计证据包与规则行为不变。

### 5.45 透明日志监控签名告警信封与外部 Webhook 投递（v0.5.45）

`scripts/transparency_log_monitor.py`、`scripts/transparency_log_monitor_scheduler.py` 与新增 `scripts/verify_monitor_alert.py` 的运维侧扩展（不新增服务端接口）

- 签名告警信封与校验：失败告警格式保持 `alert_version=1`/`alert_type="frame_pilot_transparency_monitor_alert"` 不变；新增 `validate_monitor_alert`、`monitor_alert_sha256`、`build_monitor_alert_envelope`、`validate_monitor_alert_envelope`、`verify_monitor_alert_envelope`。信封字段固定为 `envelope_version=1`、`envelope_type="frame_pilot_transparency_monitor_alert_envelope"`、`alert_sha256`（告警规范 JSON SHA-256）、`alert`、`sender_key_id`、`signature_algorithm="ed25519"`、`signature`（对除 `signature` 外字段规范 JSON 的 Ed25519 签名）。校验严格检查告警结构、信封结构、摘要匹配、签名、签名者 `key_id` 及可选 `expected_alert_sha256`/`expected_log_id`/`expected_exit_code`。
- 外部 Webhook 投递：monitor 新增 `--alert-webhook`、`--alert-signing-key`、`--alert-delivery-log`、`--alert-webhook-timeout`（默认 5 秒）、`--alert-webhook-max-attempts`（默认 3）、`--alert-webhook-backoff`（默认 0.2 秒，指数退避）、`--alert-webhook-token`（默认读取 `TRANSPARENCY_LOG_ALERT_WEBHOOK_TOKEN`）。`--alert-webhook` 与 `--alert-signing-key` 必须成对且必须搭配 `--alert-file`；`--alert-delivery-log`/`--alert-webhook-token` 必须搭配 `--alert-webhook`；webhook URL 仅接受无内嵌凭据、无 fragment 的 HTTP(S) 地址。告警触发时先写本地 JSONL，再以规范 JSON POST 信封，请求头含 `Content-Type: application/json`、`X-FramePilot-Alert-Key-Id`、`X-FramePilot-Alert-SHA256` 与可选 `Authorization: Bearer`；2xx 成功，408/425/429/5xx 与网络错误重试，其余状态不重试，HTTP 重定向被禁止并按失败处理。`--alert-delivery-log` 追加 JSONL 投递记录（`delivery_version=1`、`delivery_type="frame_pilot_transparency_monitor_alert_delivery"`、`recorded_at`、`alert_sha256`、`sender_key_id`、`envelope_sha256`、`target`、`delivered`、`attempt_count`、`http_status`、`error`、`attempts`）；本地告警写入、webhook 投递或投递日志写入任一失败均失败关闭，退出码 2，本地告警仍保留。
- 离线验证与调度：新增 `scripts/verify_monitor_alert.py`，参数 `--envelope`、`--public-key`、可选 `--expect-alert-sha256`、`--expect-log-id`、`--expect-exit-code`、`--out`，退出码 0 有效/1 验签或期望值失败/2 输入非法。调度器将告警 webhook 参数原样透传；监控因告警投递失败返回 2 时按失败轮处理并受 `--stop-on-failure`/`--max-consecutive-failures` 约束。
- 边界：webhook 仅保证投递请求经发送方 Ed25519 签名保护并在重试后确认 2xx；接收端仍需独立钉扎告警签名公钥并据此验签、按 `alert_sha256` 去重，且需自行保证接收端高可用与凭据安全。投递日志保存告警摘要与目标地址，不含 token 与告警报文原文。服务端接口、REST/MCP、归档、审计证据包与规则行为不变。

### 5.44 透明日志监控证明序列链与防重放绑定（v0.5.44）

`scripts/transparency_log_monitor.py`、`scripts/transparency_log_monitor_scheduler.py`、`scripts/verify_monitor_attestation.py`、`scripts/verify_signer_audit_log.py` 与新增 `scripts/verify_monitor_attestation_chain.py` 的运维侧扩展（不新增服务端接口）

- 证明 v2 与链字段：监控证明升级 `attestation_version=2`（`validate_monitor_attestation` 继续兼容校验 v1，v1 不参与链校验）。新增 `attestation_sequence`（正整数）与 `previous_attestation_sha256`（上一份完整证明含签名的规范 JSON SHA-256）：`sequence=1` 时上一份摘要必须为 `null`；`sequence>1` 时必须为 64 位小写 hex。新增 `monitor_attestation_sha256(doc)` 计算整份证明摘要。`build_monitor_attestation` 新增 `attestation_sequence`/`previous_attestation_sha256` 参数；`verify_monitor_attestation` 新增 `expected_sequence`/`previous_attestation_doc`，返回 `attestation_sequence`、`previous_attestation_sha256`、`previous_attestation_sha_matches`、`previous_sequence_ok`、`previous_signature_valid`、`chain_valid`；上一份证明必须结构有效、摘要匹配、序号紧邻、签名有效且 log_id/checkpoint_key_id/attestation_key_id 一致，否则 `valid=false` 并记录错误。`transparency_log_monitor.py` CLI 新增 `--attestation-sequence`（默认 1）与 `--previous-attestation`：seq>1 必须提供上一份证明，seq=1 不得提供；配置期校验上一份证明序号、log_id、checkpoint_key_id、签名者、签名与当前参数一致，错误返回 2 且不写证明。
- 调度器自动串联与启动预检：`scripts/transparency_log_monitor_scheduler.py` 检测到 `--attestation-key` 时，每轮自动传入 `--attestation-sequence <seq>`，seq>1 时自动传入 `--previous-attestation <report_dir>/monitor_<seq-1:06d>.attestation.json`。启动时对 `1..run_count` 逐份校验已有证明文件齐全、可加载、`attestation_sequence` 与运行编号一致、签名与签名者有效、`previous_attestation_sha256` 等于上一份证明摘要；调度状态中记录的上一份证明文件 SHA-256 与 `last_attestation_chain_sha256` 也必须与磁盘一致。任一缺失、断档、篡改或链摘要不符返回 2。`scheduler_state.json` 新增 `last_attestation_sequence` 与 `last_attestation_chain_sha256`。
- 离线独立验证与联合验证：`scripts/verify_monitor_attestation.py` 新增 `--expect-sequence` 与 `--previous-attestation`，输出新增 `attestation_sequence`、`previous_attestation_sha256`、`previous_attestation_sha_matches`、`previous_sequence_ok`、`previous_signature_valid`、`chain_valid`。`scripts/verify_signer_audit_log.py` 新增 `--monitor-expect-sequence` 与 `--monitor-previous-attestation`（均须搭配 `--monitor-attestation`），报告新增 `monitor_attestation_sequence`、`monitor_attestation_previous_sha256`、`monitor_attestation_previous_sha_matches`、`monitor_attestation_previous_signature_valid`、`monitor_attestation_chain_valid`；未提供链上下文时链字段为 `null` 保持兼容，结构非法返回 2，链不匹配/验签失败返回 1。
- 目录级整链验证 CLI：新增 `scripts/verify_monitor_attestation_chain.py`，参数 `--directory`、`--public-key`、可选 `--report-dir`、`--start-sequence`（默认 1）、`--expect-log-id`、`--expect-checkpoint-key-id`、`--out`。扫描目录中 `monitor_*.attestation.json`，配对同名 `.json` 报告，逐份校验证明签名/key_id/报告摘要/声明、配套报告有效性与多镜像一致声明、证明序号从起始值连续递增、文件名编号与证明序号一致、上一份证明摘要与签名匹配，输出 `valid`、`attestation_count`、`first_sequence`、`last_sequence`、`chain_linked`、`all_signatures_valid`、`all_reports_valid`、`all_claims_valid`、`last_attestation_sha256`、`files` 与 `errors`；退出码 0 整链有效、1 链断裂或任一份校验失败、2 目录/公钥/文件名/结构等输入非法。目录中缺失中间证明或包含 v1 证明均失败关闭。
- 边界：序列链绑定保证同一证明目录内连续证明不可被静默删除、重排或替换为旧证明；校验者仍需独立钉扎监控证明公钥，并妥善保存完整证明目录与同名报告。服务端接口、REST/MCP、归档、审计证据包与规则行为不变。

### 5.43 透明日志监控证明签名、失败告警与联合验证绑定（v0.5.43）

- `scripts/transparency_log_monitor.py`：`--attestation-key <Ed25519 私钥 PEM>` 与 `--attestation-out <路径>` 必须成对出现，每次运行输出 `frame_pilot_transparency_monitor_attestation`（`attestation_version=1`），包含 `issued_at`、`log_id`、`checkpoint_key_id`、`attestation_key_id`、`report_sha256`、`report_valid`、`mirror_count`、`all_mirrors_consistent`、`observed_tree_lag`、`max_tree_lag`、`tree_lag_ok`、`state_used`、`state_checked`、`state_consistent`、`state_updated`、`state_observation_count`、`highest_tree_size`、`highest_root_hash`、`error_count`、`signature_algorithm="ed25519"` 与 `signature`；签名输入为除 `signature` 外全部字段的规范 JSON。有效报告声明必须 `all_mirrors_consistent=true`、`error_count=0` 且 `highest_tree_size`/`highest_root_hash` 非空；失败报告 `report_valid=false` 且最高树/根为 null。`--alert-file` 在配置错误（2）、状态/锁错误（2）、运行失败（1）或报告/证明写入失败时追加一行 JSONL 告警（`alert_version=1`、`alert_type="frame_pilot_transparency_monitor_alert"`、`alerted_at`、`severity`、`exit_code`、`log_id`、`report_valid`、`report_sha256`、`report_file`、`error_count`、`errors` 前 20 条、`state_updated`）；成功不写告警，告警写入失败返回 2。
- `scripts/transparency_log_monitor_scheduler.py`：顺序执行 monitor，报告按 `monitor_%06d.json`、证明按 `monitor_%06d.attestation.json` 递增命名，已存在编号自动续跑不覆盖；`scheduler_state.json`（`scheduler_state_version=1`、`scheduler_state_type="frame_pilot_transparency_monitor_scheduler_state"`）记录 `run_count`、`total_failures`、`consecutive_failures`、`last_exit_code`、最近报告/证明路径与 SHA-256、`last_stderr_tail` 与 `stopped_reason`；参数含 `--report-dir`、`--interval`、`--max-runs`、`--stop-on-failure`、`--max-consecutive-failures`、`--monitor-script`、`--monitor-timeout`、`--scheduler-state-file`、`--summary-out`，其余监控参数原样透传但禁止 `--out`/`--attestation-out`；检测到 `--attestation-key` 时自动注入 `--attestation-out`；支持 SIGINT/SIGTERM 优雅退出。退出码：0 本次产生运行且无失败、1 至少一次监控失败、2 配置错误；stdout 输出调度摘要 JSON。
- `scripts/verify_monitor_attestation.py`：离线独立校验监控证明，参数 `--attestation`、`--public-key`、可选 `--report`、`--expect-log-id`、`--expect-checkpoint-key-id`、`--expect-highest-tree-size`、`--expect-highest-root-hash`、`--out`；退出码 0 有效、1 验签/摘要/声明/期望值失败、2 输入结构或公钥非法。
- `scripts/verify_signer_audit_log.py`：`--manifest-file` 模式新增 `--monitor-attestation`、`--monitor-public-key`、`--monitor-report`、`--monitor-expect-log-id`。监控参数必须搭配 `--manifest-file`；attestation 必须搭配 `--monitor-public-key`，其余监控参数必须搭配 attestation。结构非法返回 2（stderr `invalid monitor attestation:`）；验签失败、`key_id` 不符、报告摘要不符、声明无效（`report_valid` 非真、`all_mirrors_consistent` 非真、`error_count` 非零、最高树/根缺失或非法）、`log_id` 不符或与外部锚定回执的 `log_id`/`checkpoint.key_id`/`highest_tree_size == tree_size`/`highest_root_hash == checkpoint.root_hash` 不一致返回 1，错误带 `monitor attestation: ` 前缀；验证报告新增 `monitor_attestation_present`、`monitor_attestation_file`、`monitor_attestation_key_id`、`monitor_attestation_report_sha256`、`monitor_attestation_log_id`、`monitor_attestation_checkpoint_key_id`、`monitor_attestation_highest_tree_size`、`monitor_attestation_highest_root_hash`、`monitor_attestation_valid`、`monitor_attestation_signature_valid`、`monitor_attestation_key_id_matches`、`monitor_attestation_report_sha_matches`、`monitor_attestation_claims_valid`、`monitor_attestation_matches_anchor`、`monitor_attestation_errors`；未传监控参数时保持原报告结构。边界：监控证明保证监控结果与签名者身份可离线追溯，但仍依赖监控证明私钥与透明日志公钥的独立钉扎，以及调度器和告警通道持续运行。

### 5.42 透明日志一致性证明与多镜像检查点交叉监控（v0.5.42）

`scripts/external_anchor.py`、`scripts/transparency_log_service.py` 与 `scripts/transparency_log_monitor.py` 的运维侧扩展（不新增服务端接口）

- 一致性证明：`scripts/external_anchor.py` 新增 RFC 6962 §2.1.2 `consistency_proof` 与 `verify_consistency_proof`，支持 `first_tree_size=0`、`first_tree_size==second_tree_size` 边界并拒绝 `first>second`、错根、错树大小、删改/增删证明兄弟哈希。证明文档严格字段固定为 `consistency_version=1`、`consistency_type="frame_pilot_transparency_consistency_proof"`、`log_id`、`first_tree_size`、`second_tree_size`、`first_root_hash`、`second_root_hash`、`proof`；`verify_consistency_document` 核对文档与两个已签名检查点树大小/根并校验证明；`fetch_consistency_proof` 请求镜像 `GET /v1/consistency/<first>/<second>`。
- 服务端接口：`scripts/transparency_log_service.py` 新增 `TransparencyLogStore.consistency(first_tree_size, second_tree_size)` 与 `GET /v1/consistency/<first>/<second>`：要求 `0 <= first <= second <= 当前树大小`，顺序非法返回 400，`second_tree_size` 超过当前树大小返回 404；不改变 `POST /v1/log`、`GET /healthz`、`GET /v1/checkpoint`、`GET /v1/receipt/<index>` 既有行为与鉴权策略。
- 多镜像交叉监控：新增 `scripts/transparency_log_monitor.py`，参数 `--log-id`、`--log-public-key`、可重复 `--mirror NAME=URL`（名称 `[A-Za-z0-9._-]{1,64}` 唯一）、可选 `--state-file`、`--out`、`--token`（默认读取 `TRANSPARENCY_LOG_MONITOR_TOKEN`）、`--timeout`、`--max-tree-lag`、`--lock-timeout`。逐镜像校验证书结构、Ed25519 签名、`key_id` 与 `log_id`；同树大小比较根哈希，不同则报 `split view: ... same tree_size ... different root_hash`；不同树大小向较大树镜像取一致性证明并验证较小树为较大树前缀，失败报 `split view / inconsistent trees ...`；可选 `--max-tree-lag` 限制镜像间树差（超限报 `mirror tree size lag ... exceeds max allowed ...`）。
- 历史状态与防回滚：`--state-file` 为 JSON 单调监控状态（`state_version=1`、`state_type="frame_pilot_transparency_monitor_state"`、`log_id`、`key_id`、`mirrors` 逐项含 `tree_size`/`root_hash`/`issued_at`/`checkpoint_sha256`/`last_observed_at`、`highest_tree_size`、`highest_root_hash`、`observation_count`、`last_checked_at`）。每轮逐镜像比对：树大小下降报 `tree rollback detected`，同树大小根不同报 `split view detected`，树增长须从同镜像取得历史树到当前树的一致性证明并验证通过；镜像集合、`log_id`、`key_id` 与状态不一致或状态损坏返回 2。状态文件使用 `<state>.lock` 跨进程独占锁（POSIX `flock`/Windows `msvcrt.locking`，超时返回 2），仅在全部镜像与状态检查通过后通过临时文件 + `os.replace` 原子推进，任何失败返回 1 且保持状态不变。
- 报告与退出码：`--out` 输出 `report_version=1`、`report_type="frame_pilot_transparency_monitor_report"`、`valid`、`checked_at`、`log_id`、`key_id`、`mirror_count`、`mirrors`（逐镜像 `fetch_ok`、`tree_size`、`root_hash`、`checkpoint_sha256`、`signature_valid`、`key_id_matches`、`log_id_matches`、`checkpoint_valid`、`state_checked`、`state_consistent`、`state_consistency_proof_checked`、`errors` 等）、`comparisons`（`same_tree_size`、`smaller_mirror`/`larger_mirror`、`proof_checked`、`proof_sha256`、`consistent`）、`all_mirrors_same_tree_size`、`all_mirrors_consistent`、`observed_tree_lag`、`max_tree_lag`、`tree_lag_ok`、`state_checked`、`state_consistent`、`state_updated`、`state_observation_count`、`state_highest_tree_size` 与 `errors`。退出码 0 全部一致；1 镜像抓取/验签/分叉/回滚/树差/状态一致性失败（不推进状态）；2 参数、公钥、状态结构/集合或锁输入错误。
- 兼容与边界：`scripts/verify_signer_audit_log.py` 联合验证清单与外部锚定回执校验语义不变，服务端 REST/MCP 接口、采集器归档、审计证据包与规则行为不变。监控器可检出所配置多镜像之间的分叉、镜像相对历史状态的整日志回滚与树差超限；但若仅由单一镜像对不同观察者返回不同视图且所有已配置镜像均参与分叉，仍需要独立第三方观察者/公开透明日志与跨组织 gossip 才能覆盖；本轮不内建常驻调度守护进程。"

### 5.41 外部时间戳 / 只追加透明日志锚定（v0.5.41）

`scripts/external_anchor.py`、`scripts/transparency_log_service.py` 与 `scripts/verify_signer_audit_log.py` 的外部锚定扩展（运维侧脚本，不新增服务端接口）

- 透明日志与回执格式：新增参考只追加透明日志服务 `scripts/transparency_log_service.py`（标准库 `ThreadingHTTPServer` + JSONL journal，`--listen HOST:PORT`、`--log-id`、`--private-key`、`--journal`、可选 `--auth-token` 或 `TRANSPARENCY_LOG_AUTH_TOKEN`）。追加前将条目写入 journal 并 `fsync`，随后在锁内返回 Ed25519 签名检查点（`checkpoint_version=1`、`checkpoint_type="frame_pilot_external_transparency_checkpoint"`、`log_id`、`tree_size`、`root_hash`、`issued_at`、`signature_algorithm="ed25519"`、`key_id`、`signature`）与回执（`receipt_version=1`、`receipt_type="frame_pilot_external_timestamp_receipt"`、`log_id`、`log_index`、`tree_size`、`statement_type`、`statement_sha256`、`logged_at`、`leaf`、`leaf_hash`、`inclusion_proof`、`checkpoint`、`receipt_sha256`）。HTTP 接口：`GET /healthz`、`GET /v1/checkpoint`、`GET /v1/receipt/<log_index>`（当前树包含证明与当前签名检查点，索引越界 404）、`POST /v1/log`（body 仅 `statement_sha256` 与 `statement_type`，201；配置 token 时缺/错 Bearer 返回 401）。日志重启时校验 leaf 连续性与时间戳单调，时钟回滚拒绝追加。
- Merkle 包含证明：叶子哈希为 `SHA256(0x00 || canonical_json(leaf))`，内部节点为 `SHA256(0x01 || left || right)`，空树根为 `SHA256("")`；支持任意树大小索引的 `inclusion_proof` 生成与 `verify_inclusion_proof` 校验，拒绝错根、错索引、错叶子、缺/多/篡改兄弟哈希。
- 客户端与状态防回滚：`scripts/external_anchor.py submit --statement-file ... --statement-type ... --url ... --log-public-key ... --out ... [--state-file ... --expect-log-id ... --token ... --timeout ... --force --out-report ...]` 解析联合验证清单 v2 时使用清单内 `manifest_sha256`（语义规范摘要，不受文件缩进/键序影响），其它 JSON 使用规范 JSON 的 SHA-256；提交前若存在状态文件先在线获取并验证当前检查点签名，检测日志树回滚/状态领先，提交后校验回执并原子推进状态（`state_version=1`、`state_type="frame_pilot_external_anchor_state"`、`log_id`、`key_id`、`last_log_index`、`last_tree_size`、`last_logged_at`、`last_statement_sha256`、`last_receipt_sha256`），拒绝索引重放、树回滚与日志回滚。
- 离线/在线校验：`verify --receipt ... --statement-sha256 ... --log-public-key ... [--url ... --require-current --state-file ... --expect-log-id ... --token ... --timeout ... --out ...]` 校验回执结构、Ed25519 检查点签名与钉扎公钥 `key_id`、Merkle 包含证明、声明摘要与可选 `log_id`/state；`--url` 在线获取 `/v1/receipt/<index>`，校验当前包含证明与当前检查点签名，并检测日志回滚与条目替换；`--require-current` 要求回执 `tree_size` 等于日志当前树大小（发现本地证据整体回滚到旧快照），无 `--url` 返回 2。在线请求失败、stale、state 不符均返回 1。
- 联合验证清单单命令集成：`scripts/verify_signer_audit_log.py` 的 `--manifest-file` 分支新增 `--external-anchor-receipt`（必配 `--external-anchor-public-key`）及可选 `--external-anchor-url`、`--external-anchor-require-current`（须配 URL）、`--external-anchor-state`、`--external-anchor-expect-log-id`；仅可与 `--manifest-file` 搭配，脱离时返回 2。回执结构/公钥路径非法返回 2 并在 stderr 输出 `invalid external anchor receipt: ...`；签名、包含证明、摘要（绑定 `manifest_sha256`）、在线 stale、日志回滚、state 不符返回 1，报告 `valid=false`、`errors` 加 `external anchor: ...`，并新增 `external_anchor_present`、`external_anchor_valid`、`external_anchor_receipt_sha256`、`external_anchor_log_id`、`external_anchor_key_id`、`external_anchor_index`、`external_anchor_tree_size`、`external_anchor_statement_type`、`external_anchor_statement_sha256`、`external_anchor_logged_at`、`external_anchor_leaf_hash`、`external_anchor_checkpoint_signature_valid`、`external_anchor_inclusion_proof_valid`、`external_anchor_statement_matches`、`external_anchor_checkpoint_root_hash`、`external_anchor_checkpoint_issued_at`、`external_anchor_online_checked`、`external_anchor_current_tree_size`、`external_anchor_current_matches`、`external_anchor_require_current`、`external_anchor_state_checked`、`external_anchor_state_matches`、`external_anchor_errors` 等字段。未传外部锚定参数时报告与 v0.5.40 完全兼容。
- 信任边界：参考透明日志服务必须部署在独立主机/存储或不同凭证域并钉扎其 Ed25519 公钥，才能覆盖“同时回滚全部本地证据”的剩余边界；离线回执只证明历史锚定，旧快照需在线 `--require-current` 或当前包含证明检出。服务端接口、采集器归档格式、审计证据包、REST/MCP 与规则行为不变。

### 5.40 启动期预检摘要持久化与联合验证清单 v2 绑定（v0.5.40）

`scripts/fetch_audit_checkpoint.py` 与 `scripts/verify_signer_audit_log.py` 的预检证据持久化扩展（运维侧脚本，不新增服务端接口）

- 预检记录写出：采集器新增 `--witness-signer-audit-preflight-record PATH`（或 `AUDIT_WITNESS_SIGNER_AUDIT_PREFLIGHT_RECORD`），仅在采集成功写入归档与钉扎状态后以同目录临时文件 + `os.replace` 原子写出 JSON：`record_version=1`、`record_type="frame_pilot_signer_call_audit_binding_preflight"`、`summary`（即 `witness_signer_audit_binding_preflight` 完整摘要）与 `summary_sha256`（summary 规范 JSON 的 SHA-256）。预检失败保持零写入，`--verify-only` 忽略该参数且不写记录；传入该参数时采集摘要顶层新增 `witness_signer_audit_binding_preflight_record`（`record_version`/`record_type`/`path`/`summary_sha256`/`record_sha256`/`written`）。记录文件本身仍只保存启动期预检证据与摘要，不包含私钥、签名或原始日志内容。
- 清单 v2 格式：`scripts/verify_signer_audit_log.py --binding-file witness.json [--anchor-binding-file anchor.json] --preflight-record record.json --write-manifest manifest.json` 在全部既有校验与预检来源前缀复核通过后生成 `manifest_version=2` 清单，新增 `preflight_record` 块，字段固定为 `record_version`、`record_file`、`record_sha256`、`summary_sha256`、`summary`；`manifest_sha256` 覆盖该块。不传 `--preflight-record` 仍生成 `manifest_version=1` 清单，格式与原有校验行为完全兼容。
- 严格摘要校验：预检记录与清单内 `preflight_record.summary` 必须满足 `checked=true`、`bindings_checked == len(sources)`、`sources` 非空且每来源含 `source`/`path`/`records`/`head_hash`、`candidates` 非空且 `verified` 候选条数与 `sources`/`consistency` 计数一致、`witness_present`/`witness_verified`/`witness_legacy_unbound`/`witness_missing`/`anchor_present`/`anchor_verified`/`anchor_legacy_unbound`/`anchor_missing` 与候选状态严格对应、`anchor_witness_state_checked == anchor_verified`，且 `witness_bindings_consistent`/`anchor_bindings_consistent`/`binding_presence_consistent`/`anchor_witness_state_consistent` 均为 `true`；来源 `records` 不得超过清单最终条数，两层 `summary_sha256` 均须匹配规范 JSON 复算结果，否则清单非法（退出码 2）。
- 单命令复核与失败关闭：`--audit-log signer_calls.jsonl --manifest-file manifest.json [--preflight-record record.json]` 一次校验整条日志链、最终 `records`/`chain_head_hash`、清单内 witness/锚点绑定前缀，以及预检摘要 `sources` 的每个日志前缀；传入独立记录文件时还比对 `record_sha256` 与 summary 一致性。整链替换/前缀链头不符/来源条数不足报 `verification manifest preflight source <source> [<path>]: ...`，记录文件不符报 `verification manifest preflight record: ...`，均返回 1；记录文件缺失/畸形/非法 JSON 返回 2。生成阶段预检来源与当前日志前缀不符时失败关闭且不写清单。`--preflight-record` 与 `--manifest-file` 搭配可选，脱离 `--write-manifest`/`--manifest-file` 使用返回 2。
- 报告字段与兼容：校验报告新增 `verification_manifest_preflight_present`、`verification_manifest_preflight_valid`、`verification_manifest_preflight_file`、`verification_manifest_preflight_record_sha256`、`verification_manifest_preflight_summary_sha256`、`verification_manifest_preflight_sources`（逐来源 `source`/`path`/`records`/`head_hash`/`prefix_valid`）与 `verification_manifest_preflight_record_written`；生成模式回填 `verification_manifest_sha256`。`manifest_version=1` 清单校验不受影响；服务端接口、采集器归档格式、审计证据包、REST/MCP 与规则行为不变。

### 5.39 采集器预检跨种类 witness/anchor 状态一致性（v0.5.39）

`scripts/fetch_audit_checkpoint.py` 的启动期绑定预检扩展（运维侧脚本，不新增服务端接口）

- 跨种类状态核对：`consistency` 新增 `anchor_witness_state_checked`（已比对锚点数）与 `anchor_witness_state_consistent`（成功时为 `true`）。对每个 `status=verified` 的既有锚点，提取其 `witness_seq`、`witness_hash`、`archive_seq`、`entry_hash` 与 `updated_at`，与全部已验证主归档/镜像 witness 的 `witness_seq`、规范 JSON 哈希 `witness_hash`、`archive_seq`、`entry_hash` 与 `witnessed_at` 逐一比对；旧版无绑定来源或仅 legacy 锚点不含可跨比的已验证 witness 状态时跳过，保持兼容。
- 失败关闭：任一字段不一致即报 `witness anchor state mismatch: <anchor_path> witness_seq X witness_hash <hash> does not match witness <witness_path> witness_seq Y witness_hash <hash> (fields: ...)` 并退出码 2，发生在任何外部签名器 `describe`/`sign` 调用、检查点拉取与归档/镜像/锚点/状态写入之前且零写入。拦截单锚点回退到旧版本但绑定前缀仍自洽、多锚点同时回退到同一旧状态（彼此一致绕过锚点分歧检查）、仅回拨锚点时间戳等混搭。
- 合法差异与兼容：允许锚点与 witness 的审计绑定前缀条数不同（例如 witness 绑定 45 条、锚点绑定 47 条），只要求两份签名的状态元组与时间一致；不改变 witness/历史/清单/锚点文件格式、审计证据包、REST/MCP 与规则行为；`--verify-only` 不执行绑定预检，空报告 `anchor_witness_state_checked=0`、`anchor_witness_state_consistent=true`。

### 5.38 采集器预检多副本一致性与来源明细（v0.5.38）

`scripts/fetch_audit_checkpoint.py` 的启动期绑定预检扩展（运维侧脚本，不新增服务端接口）

- 来源清单：成功摘要顶层 `witness_signer_audit_binding_preflight` 在保留 `checked`、`bindings_checked`、`sources` 的基础上新增 `candidates`。主归档记为 `role=primary`，每个 `--mirror-dir` 记为 `role=mirror`，每个 `--witness-anchor` 记为 `role=anchor`；每项固定包含 `kind`（`witness`/`witness_anchor`）、`role`、`path`、`status`、`reason`、`records`、`head_hash` 与 `binding_source`。状态包括 `verified`（签名与当前日志前缀均通过）、`legacy_unbound`（合法旧版 witness/锚点但无审计绑定）、`missing_witness`（归档目录存在但缺少 `witness.json`）、`missing_archive`（归档目录不存在或不是目录）、`missing_anchor`（锚点文件尚不存在）；只有 `verified` 条目带 `records`/`head_hash`/`binding_source` 并进入原有 `sources`。
- 一致性汇总：新增 `consistency`，包含 `witness_present`/`witness_verified`/`witness_legacy_unbound`/`witness_missing`、`anchor_present`/`anchor_verified`/`anchor_legacy_unbound`/`anchor_missing` 计数及 `witness_bindings_consistent`/`anchor_bindings_consistent`/`binding_presence_consistent`，成功摘要中三个标志均为 `true`。
- 存在性失败关闭：只要存在任一 `verified` 来源，而其他既有来源状态为 `legacy_unbound` 或 `missing_witness`，或主归档为 `missing_archive`/`missing_witness`，即以 `signer call audit binding presence mismatch: ...` 退出码 2 失败关闭，覆盖主归档/镜像/锚点被回滚到旧版无绑定快照、镜像 `witness.json` 被删除、主归档被删除或旧版锚点混入等场景；旧版全部来源均无绑定时继续兼容，尚不存在的新镜像目录或新锚点文件不计入存在性冲突。
- 副本分歧失败关闭：主归档与各镜像的 `verified` witness 绑定必须条数一致且链头一致，否则报 `witness archive audit binding divergence: <path> binds X records <head> but <path> binds Y records <head>`；多个既有锚点之间同理报 `witness anchor audit binding divergence: ...`。校验发生在任何外部签名器 `describe`/`sign`、检查点拉取与归档/镜像/锚点/状态写入之前，退出码 2 且零写入。
- 兼容与只读语义：`--verify-only` 不执行预检，报告顶层 `witness_signer_audit_binding_preflight` 输出空 `candidates` 与全零计数、全 `true` 标志的 `consistency`；不改变既有 `sources` 条目语义与服务端接口、归档/锚点格式、审计证据包、REST/MCP 与规则行为。

### 5.37 审计链绑定联合验证清单与单命令尾部校验（v0.5.37）

`scripts/verify_signer_audit_log.py` 的联合验证清单扩展（运维侧脚本，不新增服务端接口）

- 清单格式：版本化 JSON，顶层字段固定为 `manifest_version=1`、`manifest_type="frame_pilot_signer_audit_verification_manifest"`、`chain_version=1`、`genesis_hash`（64 个 `0`）、最终 `records`（非负整数）、`chain_head_hash`（64 位小写 hex，零条数时必须为创世哈希）、`bindings`（1–2 项）与 `manifest_sha256`。每条绑定固定包含 `binding_version=1`、`source`（`witness` 或 `witness_anchor`，不得重复）、`binding_file`（非空单行路径字符串）、`records`（非负整数且不得超过清单最终条数）与 `head_hash`（64 位小写 hex 且满足零/非零创世边界）。`manifest_sha256` 为去掉该字段后全部字段规范 JSON 的 SHA-256；它只保护清单在存储/传输中的完整性，不替代签名 witness/锚点自身的 Ed25519 签名。
- 生成与失败关闭：`--binding-file witness.json [--anchor-binding-file anchor.json] --write-manifest manifest.json` 在完成 witness 绑定、整条日志链（含既有 `--expect-*`）与锚点前缀绑定校验后，只有全部通过且日志尾部有效时才写出清单，并在报告中记录 `verification_manifest_written`；任一失败返回 1 且不创建/覆盖清单文件。`--write-manifest` 必须搭配 `--binding-file`，`--anchor-binding-file` 必须搭配 `--write-manifest`，非法绑定文件返回 2。
- 单命令校验：`--audit-log signer_calls.jsonl --manifest-file manifest.json` 一次完成清单结构/摘要完整性校验、整条日志哈希链校验、最终 `records`/`chain_head_hash` 固定，以及清单内每个绑定前缀的条数与链头校验。即使日志被截断到最后一个绑定前缀之后（所有绑定仍匹配），最终条数与链头仍会拒绝（`record count mismatch` / `chain head mismatch`）；整链替换则在最终链头之外同时报告 `verification manifest binding witness: bound prefix head mismatch ...` / `verification manifest binding witness_anchor: bound prefix head mismatch ...`。`--manifest-file` 与 `--binding-file`、`--anchor-binding-file`、`--write-manifest`、所有 `--expect-*` 互斥（返回 2）；清单缺失/不可读/非法 JSON/字段或版本不符/重复来源/边界非法/摘要不符均返回 2 并在 stderr 输出 `invalid verification manifest: ...`，不输出校验报告。清单 `records=0` 时自动允许空日志；`allow_empty` 仍可与 `--manifest-file` 同传。
- 报告字段与兼容：校验报告新增 `verification_manifest_file`、`verification_manifest_integrity_valid`、`verification_manifest_sha256`、`verification_manifest_bindings`（逐项含 `source`/`binding_file`/`records`/`head_hash`/`prefix_valid`）与 `verification_manifest_written`；生成模式原有 `binding_file`/`bound_records`/`bound_head_hash`/`bound_prefix_valid` 语义不变，未启用新参数时既有 CLI、报告字段与 0/1/2 退出码完全兼容。服务端接口、采集器归档格式、审计证据包与 REST/MCP/规则行为不变。

### 5.36 采集器启动期审计链绑定预检（v0.5.36）

`scripts/fetch_audit_checkpoint.py` 的启动期防整链替换扩展（运维侧脚本，不新增服务端接口）

- 启动期交叉校验：非 `--verify-only` 采集在构造审计记录器并完成日志哈希链校验后、调用任何外部签名器（`describe`/`sign`）与拉取检查点之前，读取主归档及全部 `--mirror-dir` 的 `witness.json` 绑定（当前 witness 无绑定字段时，逆序查找 `witness_history.jsonl` 与封存段中最近一条带绑定的历史记录），以及全部既有 `--witness-anchor` 的绑定。先用命令行提供的受信任 witness / anchor（缺省回退 witness）公钥与 `--witness-revoked-key-id` 验证绑定所在 witness 或锚点签名（既有锚点签名缺失视为非法），再用当前 `--witness-signer-audit-log` 的已校验哈希链核对绑定：日志条数不得少于绑定 `signer_call_audit_prefix_records`，且第 N 条记录的 `record_hash` 必须等于绑定 `signer_call_audit_prefix_head_hash`（N=0 要求创世哈希）。
- 失败关闭语义：整份日志被替换为另一条从头重算且自洽的链时报 `signer call audit log binding mismatch (...): record N expected ..., got ...`；日志被截断到绑定条数之前报 `signer call audit log binding incomplete (...): log has X records, binding requires N`；现有绑定存在但本次未启用 `--witness-signer-audit-log` 时报 `signer call audit log binding requires --witness-signer-audit-log (...)`；绑定签名验签失败报 `prior witness signer call audit binding verification failed (...)` / `prior witness anchor signer call audit binding verification failed (...)`。以上均在签名器调用、网络拉取与任何归档/镜像/锚点/状态写入前以退出码 2 失败关闭，避免替换后的日志被新 describe 记录继续追加。
- 兼容与摘要：旧版无绑定字段的 witness 或锚点记录保持兼容；`--verify-only` 仍不读取或创建调用审计日志、不调用外部签名器。成功采集摘要新增顶层 `witness_signer_audit_binding_preflight`（`checked`、`bindings_checked`、`sources`，逐来源记录 `source`/`path`/`records`/`head_hash`；首次采集无既有绑定或旧版归档时为 `checked=false`、`bindings_checked=0`、`sources=[]`）。服务端接口、审计证据包格式、REST/MCP 与规则行为不变。

### 5.35 调用审计日志链头签名绑定与离线前缀校验（v0.5.35）

`scripts/fetch_audit_checkpoint.py` 与 `scripts/verify_signer_audit_log.py` 的签名绑定与离线校验扩展（运维侧脚本，不新增服务端接口）

- 见证绑定字段：启用 `--witness-signer-audit-log` 写入 witness 时，`witness.json` 与 `witness_history.jsonl` 记录在 Ed25519 签名前新增成组字段 `signer_call_audit_chain_version`（必须为 `1`）、`signer_call_audit_prefix_records`（非负整数，截至所有外部签名器 describe 完成、witness sign 调用之前的审计日志条数）与 `signer_call_audit_prefix_head_hash`（64 位小写 hex，该前缀的 `record_hash`，零条数时必须为 64 个 `0`）。字段随 witness 签名、历史链与外部锚点 `witness_hash` 受保护；旧版无字段 witness 记录继续合法；未配置审计日志时不写这些字段。
- 锚点绑定字段：外部锚点在 witness 与 manifest 签名调用完成之后、锚点签名之前读取同一组审计链前缀快照并写入锚点（`anchor_version=1` 不变），覆盖所有 describe、witness sign 与 manifest sign 审计记录；同一组字段进入锚点内嵌 Ed25519 签名，旧版无字段锚点继续可验签。字段部分出现、版本不符、条数为负、非 64 位小写 hex、零条数但非创世哈希、非零条数却为创世哈希均报 `witness ... signer call audit ...` 并以退出码 2 失败关闭。
- 摘要与只读报告：采集摘要 `witness` 新增 `signer_call_audit_prefix_bound`、`signer_call_audit_prefix_records`、`signer_call_audit_prefix_head_hash`；`--verify-only` 顶层报告与 `archives` 条目新增 `witness_signer_call_audit_prefix`（无绑定旧记录为 `null`），校验字段结构并随 witness 签名一起验签。
- 离线脚本绑定校验：`scripts/verify_signer_audit_log.py` 新增 `--binding-file PATH`（读取 `witness.json` 或外部锚点 JSON 中的 `signer_call_audit_*` 字段，缺失/部分/非法时退出码 2）以及 `--expect-prefix-records N` 与 `--expect-prefix-head HEX`（须成对提供，可与 `--binding-file` 互校，冲突退出码 2）。校验日志完整链后，再检查日志至少有 N 条且第 N 条记录的 `record_hash` 等于绑定前缀链头：整份日志被替换为另一条从头重算且自洽的哈希链时报 `bound prefix head mismatch at record N: ...`，日志不足 N 条时报 `bound prefix incomplete: log has X records, witness bound N`，均返回 1。报告新增 `binding_file`、`bound_records`、`bound_head_hash`、`bound_prefix_valid`；原有 `--expect-head`/`--expect-records`/`--allow-empty`/`--out` 行为不变。
- 兼容与边界：绑定覆盖到签名动作之前的日志前缀（witness 签名前或锚点签名前），执行该次签名的记录本身及锚点签名记录仍由最终发布摘要 `--expect-head`/`--expect-records` 固定；`--verify-only` 仍不读取或创建调用审计日志；`--gate` 无须新增参数，归档与锚点旧格式继续兼容；服务端接口、审计证据包格式、REST/MCP 与规则行为不变。

### 5.34 外部签名器调用审计日志哈希链与离线校验（v0.5.34）

`scripts/fetch_audit_checkpoint.py` 与 `scripts/verify_signer_audit_log.py` 调用审计防篡改扩展（运维侧脚本，不新增服务端接口）

- 审计记录 v2：每条外部签名器调用审计记录 `audit_version=2`，在 v0.5.32 的 9 个字段之外新增 `prev_hash`（64 位小写十六进制，首条为 64 个 `0`，后续等于上一条 `record_hash`）与 `record_hash`。`record_hash` 为对记录除 `record_hash` 外全部字段的规范 JSON（键排序、UTF-8、紧凑分隔符、不转义非 ASCII）计算 SHA-256 的小写十六进制摘要；字段覆盖时间、角色、操作、结果、退出码、耗时、`key_id` 与命令名，仍不记录 payload、签名、stdout、stderr 或私钥。
- 追加前链校验与失败关闭：非 `verify-only` 采集在构造审计记录器时若目标日志已存在，先完整校验其哈希链（JSON 对象与字段集合、版本、时间格式、枚举、退出码/耗时/`key_id`/命令语义、`prev_hash` 连续性、`record_hash` 复算）；任何空行、缺字段/多字段、旧 v1 记录、换序、删行、截断（缺少尾部换行）或字段篡改均报 `witness signer audit log chain invalid: line N: ...`，退出码 2 且不调用签名器、不拉取、不创建归档目录或追加新行。读取失败报 `failed to read witness signer audit log: ...`。追加使用 `O_APPEND` 写入完整单行并 `fsync`，成功写入后才推进内存链头。
- 摘要字段：成功采集摘要 `witness_signer_audit` 保留 v0.5.32 字段并新增 `chain_version=1`、`chain_genesis_hash`（64 个 `0`）、`chain_head_hash`（空日志为 `null`）与 `chain_length`（日志累计记录数，含本次运行之前已存在记录）；`records_written` 仍只表示本次运行写入条数。
- 独立离线校验脚本：新增 `scripts/verify_signer_audit_log.py --audit-log PATH [--expect-head HEX] [--expect-records N] [--allow-empty] [--out FILE]`，独立实现同一哈希链校验（不复用采集器私有函数），输出 JSON 报告（`valid`、`audit_version`、`chain_version`、`records`、`chain_head_hash`、`genesis_hash`、`expected_head`、`expected_records`、`allow_empty`、`errors`、`path`）。有效返回 0；缺失/不可读、非 UTF-8、空日志（未传 `--allow-empty`）、截断、篡改、链断裂或摘要/条数期望不符返回 1；参数非法或写报告失败返回 2。可配合 `--expect-head`/`--expect-records` 固定已发布的日志摘要，检出整段删减或尾部截断。
- 兼容与边界：`--verify-only` 不读取、不校验、不创建既有调用审计日志，保持只读无副作用；未配置 `--witness-signer-audit-log` 时摘要中 `chain_*` 为 `chain_version=1`、`chain_genesis_hash=64 个 0`、`chain_head_hash=null`、`chain_length=0`。v0.5.32 旧版 v1 日志不自动迁移，需人工归档后启用新日志路径；服务端接口、审计证据包格式、REST/MCP 与规则行为不变。

### 5.33 钉扎清单见证绑定与状态回滚防护（v0.5.33）

`scripts/fetch_audit_checkpoint.py` 钉扎清单防重放状态外部锚定扩展（运维侧脚本，不新增服务端接口）

- 见证绑定字段：当非 `verify-only` 采集提供 `--witness-signer-pin-file` 并写入见证记录时，每条新签名的 `witness.json` 及 `witness_history.jsonl`（含封存段）记录新增成组字段 `signer_pin_bundle_version`（必须为 `1`）、`signer_pin_bundle_seq`（非负整数）、`signer_pin_bundle_sha256`（64 位小写十六进制清单规范字节指纹）、`signer_pin_bundle_policy_id`（非空）、`signer_pin_bundle_signer_key_id`（合法 `key_id`）。字段写入在 witness Ed25519 签名之前，因而被 witness 签名、历史链 `prev_witness_hash`、归档行绑定及外部锚点 `witness_hash` 共同覆盖；未使用钉扎清单时仍写入不含这些字段的旧格式 witness。任何字段只出现一部分、版本不符、序号/指纹/策略 ID/签名者 ID 非法均报 `witness signer_pin_bundle_* ...` 并失败关闭；旧版无绑定字段的 witness 记录继续合法。
- 采集高水位复核：在取得钉扎状态跨进程锁后、拉取检查点前，采集器从 `witness.json` 与见证历史（活动 `witness_history.jsonl` 及最近封存段，逆序查找最近绑定记录）读取已签名绑定高水位，并执行：当前 `bundle_seq` 低于见证高水位报 `pin bundle replay detected: bundle_seq <seq> is lower than witnessed <bound>`；序号相同但 `bundle_sha256` 不同报 `pin bundle sequence divergence detected at bundle_seq <seq> against witnessed binding`；均退出码 2，不拉取、不写归档/镜像/锚点/状态。即使 `signer_pin_state.json` 被删除、替换为空或回滚到旧版本，旧清单也无法重放；若状态文件缺失但清单序号等于或高于见证高水位，则允许继续采集并重新原子写入状态。
- 摘要字段：成功采集摘要 `witness_pin_bundle_state` 新增 `witness_binding_status`（`matched` / `advanced` / `null`，首次无见证绑定时为 `null`）与 `witness_bound_bundle_seq`（本次复核看到的见证高水位，无则为 `null`）；`witness` 摘要新增 `signer_pin_bundle_bound`、`signer_pin_bundle_seq`、`signer_pin_bundle_sha256`、`signer_pin_bundle_policy_id`。`witness_pin_bundle_state.status` 语义保持不变（`initialized`/`advanced`/`unchanged`）。
- 离线校验：`--verify-only` 校验 `witness.json`、活动历史与全部封存段记录中的绑定字段结构，并要求整个见证历史中绑定序号单调递增、同序号清单指纹不分叉；违反时 `valid=false` 并在 `errors` 报 `witness history signer_pin_bundle_seq rollback detected at witness_seq <n>: <seq> < <bound>` 或 `witness history signer_pin_bundle sequence divergence detected at witness_seq <n>: bundle_seq <seq>`。无绑定字段的旧历史记录被跳过而不报错；`--verify-only` 仍不加载钉扎清单/信任公钥/状态文件与锁。
- 兼容与边界：不新增参数、不改动 pin bundle 或状态文件格式；`witness_version` 仍为 2，绑定字段为可选扩展；未提供 `--witness-signer-pin-file` 时不写绑定字段，行为与 v0.5.32 一致；`strict` 角色分离、`external` 托管、签名器审计/预算与旧归档在多副本/分段场景下继续兼容；REST/MCP 与规则行为不变。

### 5.32 外部签名器调用审计与调用次数上限（v0.5.32）

`scripts/fetch_audit_checkpoint.py` 外部签名器可观测性与调用预算扩展（运维侧脚本，不新增服务端接口）

- 调用审计日志：新增 `--witness-signer-audit-log`（默认读取 `AUDIT_WITNESS_SIGNER_AUDIT_LOG`），配置后每次外部签名器子进程调用（`describe` 与 `sign`，覆盖 witness / manifest / anchor 三类角色）以单行紧凑 JSONL 追加写入该路径，父目录按需创建，文件以 `0600` 权限打开。每条记录仅含 `audit_version=1`、`recorded_at`（UTC ISO-8601 Z）、`role`、`operation`、`outcome`、`exit_code`、`duration_ms`、`key_id`、`command`（仅可执行文件名），不记录 payload、签名、stdout、stderr 或私钥。`outcome` 取值包括 `ok`、`timeout`、`os_error`、`nonzero_exit`、`empty_response`、`invalid_json`、`malformed_response`、`unsupported_protocol`、`denied_budget`。日志写入失败在拉取检查点与创建归档目录前以退出码 2 失败关闭。
- 调用次数上限：新增 `--witness-signer-max-calls`（默认读取 `AUDIT_WITNESS_SIGNER_MAX_CALLS`，默认 `0` 不限制），须为非负整数，负数、小数、布尔或非数字均报 `--witness-signer-max-calls must be a non-negative integer` 并退出码 2。每个外部签名器子进程调用（含初始化 `describe`）在启动进程前扣减预算；达到上限后拒绝继续调用，报 `witness signer call budget exceeded: limit <N>`，退出码 2，不拉取、不写归档/镜像/锚点/状态；被拒调用不启动子进程，并在启用审计日志时追加一条 `outcome=denied_budget` 记录。全部 `describe` 完成后、拉取前还会按本次活动外部签名角色与锚点数量核算最坏所需调用总数（每个外部角色 `describe`、witness/manifest 各一次 `sign`、每个锚点一次 `sign`），若剩余预算不足以覆盖则同样在拉取前报 `witness signer call budget exceeded: limit <N>` 并以退出码 2 零写入，避免签名阶段中途超限。
- 摘要字段：成功采集摘要顶层新增 `witness_signer_audit`，包含 `audit_version`、`log_enabled`、`log_path`（禁用时为 `null`）、`max_calls`、`total_calls`、`successful_calls`、`failed_calls`、`denied_calls`、`records_written` 与 `by_role`（三角色各自的 `calls`/`successful`/`failed`/`denied`）。失败或预检拒绝时不输出采集摘要，但已发生或被拒的调用仍写入审计日志。`--verify-only` 未提供签名器命令时不调用外部签名器、不写审计日志。
- 兼容与边界：不新增密钥体系，不改动外部签名器 stdin/stdout JSON 协议、witness/历史/清单/锚点文件格式或服务端接口；未配置两个新参数时外部签名器行为与 v0.5.31 一致；REST/MCP 与规则行为不变。

### 5.31 防重放状态跨进程文件锁（v0.5.31）

`scripts/fetch_audit_checkpoint.py` 钉扎清单防重放状态并发保护扩展（运维侧脚本，不新增服务端接口）

- 参数与锁文件：新增 `--witness-signer-pin-state-lock-timeout`（默认读取 `AUDIT_WITNESS_SIGNER_PIN_STATE_LOCK_TIMEOUT`，未提供时为 `30` 秒），须为非负有限数，负数、`nan`、`inf` 或非数字均预检退出码 2 且不创建归档。锁文件固定为 `<witness-signer-pin-state>.lock`（默认 `<out-dir>/signer_pin_state.json.lock`），权限 `0600`，首次获取时写入固定标记字节；释放后锁文件保留作为协调侧车，避免删除重建导致等待者互斥失效。
- 加锁时序与锁内复核：仅在提供 `--witness-signer-pin-file` 的非 `verify-only` 采集路径中，完成清单验签、有效期、策略/角色/托管/钉扎与初始状态预检后、拉取检查点前，以独占非阻塞轮询方式获取文件锁（POSIX `flock` / Windows `msvcrt.locking`）。获取锁后重新读取状态文件并再次执行 `bundle_seq`/指纹校验：若预检与加锁之间其他采集器已推进或改写状态，锁内复核以退出码 2 拒绝 `pin bundle replay detected` 或 `pin bundle sequence divergence detected`，不拉取、不写归档/镜像/锚点/状态。轮询超过超时时间报 `timed out waiting for pin bundle state lock after <N>s`，退出码 2，不拉取不写归档；锁文件打开/创建失败报 `failed to acquire pin bundle state lock: ...`。
- 持锁范围与释放：锁持有覆盖拉取检查点、验证、`ingest_checkpoint` 写入与状态原子推进全过程，正常返回、拉取失败、持久化失败等所有路径在 `finally` 释放锁；同序号同指纹的 `unchanged` 采集不重写状态文件，但仍串行执行并返回摘要。
- 摘要与兼容：采集摘要 `witness_pin_bundle_state` 新增 `lock_path`（实际锁文件路径）与 `lock_wait_ms`（本次等待锁耗时毫秒）。不提供清单时完全不读写状态与锁。`--verify-only` 不读取清单、信任公钥、防重放状态与锁文件，不受其他采集器持锁影响。不改变 witness、历史、清单侧车与锚点文件格式；REST/MCP 与规则行为不变。

### 5.30 钉扎清单单调序号防重放（v0.5.30）

`scripts/fetch_audit_checkpoint.py` 钉扎清单防重放状态扩展（运维侧脚本，不新增服务端接口）

- 清单序号：`pinned-signers.json` 顶层新增非负整数 `bundle_seq`（参与 Ed25519 签名与 `bundle_sha256` 计算，写入 `witness_pin_bundle.bundle_seq`）；省略时按 `0` 兼容 v0.5.29 旧清单，负数、布尔值、字符串、小数均报 `pin bundle bundle_seq must be a non-negative integer` 并退出码 2。
- 状态文件：新增 `--witness-signer-pin-state`（默认读取 `AUDIT_WITNESS_SIGNER_PIN_STATE`，未提供时使用 `<out-dir>/signer_pin_state.json`）。状态顶层严格限定 `state_version=1`、`bundle_seq`、`bundle_sha256`、`policy_id`、`signer_key_id`、`not_before`、`expires_at`、`updated_at`；未知字段、缺失字段、非法版本/序号/指纹/UTC 时间或 `not_before >= expires_at` 均报 `pin bundle state ...` 并退出码 2。建议将状态放在独立受保护或 WORM 路径，避免与归档一起被删除重置。
- 重放与分叉拒绝：采集预检读取已有状态，`bundle_seq < 已接受序号` 报 `pin bundle replay detected: bundle_seq <seq> is lower than accepted <accepted>`；序号相同但 `bundle_sha256` 不同报 `pin bundle sequence divergence detected at bundle_seq <seq>`；任一失败退出码 2，在拉取检查点、创建归档/镜像/锚点及修改状态前失败关闭（零写入）。
- 状态推进：首次使用（状态文件不存在）成功采集后状态为 `initialized`；`bundle_seq` 更高成功采集后为 `advanced`，均以同目录临时文件 + `os.replace` 原子写入状态；同序号同指纹再次成功采集为 `unchanged`，不重写状态文件。状态仅在 `ingest_checkpoint` 成功返回后写入。
- 摘要与兼容：采集摘要顶层新增 `witness_pin_bundle_state`（`state_version`、`status`、`bundle_seq`、`bundle_sha256`、`path`）；不提供清单时不读写状态。`--verify-only` 不加载清单、信任公钥与防重放状态。不改变 witness、历史、清单侧车与锚点文件格式；REST/MCP 与规则行为不变。

### 5.29 版本化签名钉扎策略清单（v0.5.29）

`scripts/fetch_audit_checkpoint.py` 钉扎配置完整性与有效期扩展（运维侧脚本，不新增服务端接口）

- 清单文件：新增 `--witness-signer-pin-file`（默认读取 `AUDIT_WITNESS_SIGNER_PIN_FILE`）指向 `pinned-signers.json`，新增可重复 `--witness-signer-pin-trust-public-key` 指定清单签名者信任的 Ed25519 公钥文件（PEM 或 Base64 原始 32 字节）。清单顶层仅允许 `bundle_version`、`policy_id`、`key_pin_policy`、`issued_at`、`not_before`、`expires_at`、`pins`、`approval`、`signature`；`bundle_version` 必须为 `1`，`policy_id` 非空，`key_pin_policy` 为 `any` 或 `pinned`，三个时间戳为严格 UTC ISO-8601 且 `not_before < expires_at`、`issued_at <= expires_at`，`pins` 仅允许 `witness`/`manifest`/`anchor` 角色且值为公钥列表，`approval` 可选且必须为对象。
- 验签与指纹：`signature` 仅允许 `algorithm`（必须 `ed25519`）、`key_id`、`public_key`、`signature`；`key_id` 必须等于由 `public_key` 派生的 `ed25519:<sha256前16位>`，签名覆盖排除 `signature` 后的规范 JSON 字节，`public_key` 必须命中信任公钥列表，签名必须为 64 字节 Base64 且通过 Ed25519 验签。`bundle_sha256` 记录同一规范 JSON 字节的 SHA-256 作为清单指纹。未提供清单时不要求信任公钥。
- 策略与合并：提供清单时以清单内 `key_pin_policy` 为准；若命令行同时显式传入不同的 `--witness-key-pin-policy`，预检报 `pin bundle key_pin_policy <bundle> conflicts with --witness-key-pin-policy <cli>` 并退出码 2。清单三角色钉扎与命令行 `--witness-*-signer-public-key` 显式钉扎按角色合并去重后生效；合并后的列表与活动签名器按 v0.5.28 钉扎规则校验。
- 有效期与零写入：采集器在拉取检查点与创建归档/镜像/锚点前按当前 UTC 时间校验 `not_before <= now <= expires_at`，未生效报 `pin bundle not yet valid until <ts>`，过期报 `pin bundle expired at <ts>`；清单缺失、非法 JSON、未知字段、版本不符、非法公钥、未信任签名者、签名篡改或有效期失败均在预检以退出码 2 失败关闭，不创建归档目录且零写入。`--verify-only` 不加载/不校验钉扎清单，按信任公钥离线验签。
- 摘要字段：采集摘要顶层新增 `witness_pin_bundle`；未提供清单时为 `null`，提供时为包含 `policy_id`、`bundle_version`、`key_pin_policy`、`bundle_sha256`、`signer_key_id`、`issued_at`、`not_before`、`expires_at` 与 `pin_counts`（各角色钉扎数量）的对象。不改变 witness、历史、清单侧车与锚点文件格式。
- 兼容与边界：不提供 `--witness-signer-pin-file` 时行为与 v0.5.28 完全一致；`strict` 角色分离策略、`external` 托管策略均可与签名钉扎清单同时启用；清单签名密钥与角色签名器密钥相互独立，建议离线保管；REST/MCP 与规则行为不变。

### 5.28 签名器公钥钉扎策略（v0.5.28）

`scripts/fetch_audit_checkpoint.py` 签名器身份钉扎扩展（运维侧脚本，不新增服务端接口）

- 钉扎公钥：新增可重复 `--witness-signer-public-key`、`--witness-manifest-signer-public-key`、`--witness-anchor-signer-public-key`（PEM 或 Base64 原始 32 字节 Ed25519 公钥文件），分别指定 witness / 清单侧车 / 外部锚点活动签名器允许的公钥。只要某角色提供钉扎列表（无论策略为 `any` 还是 `pinned`），该角色当前活动签名器公钥必须命中列表，否则 CLI 预检退出码 2、stderr 报 `<role> signer public key does not match pinned key (<key_id>)`，不拉取、不创建归档目录且零写入；多个公钥可并存作为轮换窗口。与 witness 共享同一公钥的清单/锚点签名器可回退使用 `--witness-signer-public-key`，独立角色签名器必须在 `pinned` 下提供对应角色钉扎公钥。
- 钉扎策略：新增 `--witness-key-pin-policy {any,pinned}`（默认 `any` 保持兼容）。`pinned` 要求写入路径全部活动签名角色（witness，以及配置时的 manifest 与 anchor）均提供钉扎公钥且与活动签名器匹配；缺失时分别报 `--witness-key-pin-policy pinned requires --witness-signer-public-key` / `... --witness-manifest-signer-public-key` / `... --witness-anchor-signer-public-key`，有钉扎但缺少 witness 签名器报 `... requires a witness signer`，均在网络请求与写入前退出码 2。钉扎同时校验文件私钥与外部签名器，防止签名器进程或适配器被替换后以新密钥继续签发；`--verify-only` 忽略钉扎策略，按信任公钥离线验签。
- 摘要字段：采集摘要顶层新增 `witness_key_pin_policy`；`witness` 新增 `witness_signer_key_pinned`、`manifest_signer_key_pinned`、`anchor_signer_key_pinned`（活动签名角色启用钉扎且匹配为 `true`，未启用钉扎为 `false`，本次未产生清单侧车/锚点签名时为 `null`）。不改变 witness、历史、清单侧车与锚点文件格式。
- 库级约束与边界：`ingest_checkpoint` 新增 `witness_key_pin_policy` 及三角色 `witness_*signer_pin_public_keys` 参数，在任何归档/镜像/锚点写入前规范化并校验公钥格式、策略与匹配关系，违者抛 `CheckpointError`；`strict` 角色分离策略与 `pinned` 可同时启用，要求三角色独立签名器各自命中角色钉扎；`external` 托管策略与 `pinned` 可同时启用；REST/MCP 与规则行为不变。

### 5.27 进程外签名器与外部密钥托管策略（v0.5.27）

`scripts/fetch_audit_checkpoint.py` 外部密钥托管边界扩展（运维侧脚本，不新增服务端接口）

- 外部签名器协议：新增 `--witness-signer-command`、`--witness-manifest-signer-command`、`--witness-anchor-signer-command`（也可由 `AUDIT_WITNESS_SIGNER_COMMAND`、`AUDIT_WITNESS_MANIFEST_SIGNER_COMMAND`、`AUDIT_WITNESS_ANCHOR_SIGNER_COMMAND` 提供），与同角色文件私钥参数互斥（同时提供 CLI 退出码 2）；提供清单/锚点签名命令时必须同时提供 witness 文件私钥或 witness 签名命令，否则退出码 2 且不写入。采集器不解析 shell，按 argv 直接启动独立进程，通过 stdin 单行 JSON 请求、stdout 单行 JSON 响应调用：`describe` 返回 `protocol_version=1` 与 Base64 原始 32 字节 Ed25519 公钥（可选 `key_id` 须匹配派生标识）；`sign` 请求携带 Base64 payload 与 `algorithm="ed25519"`，响应须返回同一公钥与 Base64 64 字节签名。
- 失败关闭：非零退出、超时、空响应、非法 JSON、非对象响应、协议版本不符、公钥在 describe/sign 之间变化、`key_id` 漂移、缺失/非法签名及验签失败均抛出 `CollectorError`，在归档/镜像/锚点写入前中止，不产生部分取证文件；每次 sign 的返回签名都会由采集器用 describe 阶段固定的公钥在本地重新验签。
- 托管策略：新增 `--witness-key-custody-policy {any,external}`（默认 `any` 保持兼容）。`external` 要求写入路径所有活动签名角色（witness，以及配置时的 manifest 与 anchor）均由外部签名器提供；`compat` 下未单独提供清单/锚点签名命令时回退复用 witness 外部签名命令。任一活动角色使用文件私钥、缺少 witness 签名器，CLI 在拉取检查点与创建归档目录前返回退出码 2，stderr 报 `--witness-key-custody-policy external requires witness signer with external custody` 或 `... manifest/anchor signer with external custody (found file)`；`--verify-only` 忽略该托管策略，仅按既有信任公钥校验离线归档。
- 摘要字段：采集摘要顶层新增 `witness_key_custody_policy`；`witness` 摘要新增 `witness_signer_custody`、`manifest_signer_custody`、`anchor_signer_custody`（仅在该角色本次实际签名时输出 `external`/`file`，未产生对应签名对象时为 `null`）。默认 `any` 与旧文件私钥输出 `file`/`any`，不改变 witness、历史、清单侧车与锚点文件格式。
- 兼容与边界：进程外签名器拆分采集器进程与私钥材料的托管边界，签名算法、签名覆盖范围与归档格式不变；`strict` 角色分离策略可与 `external` 托管策略同时启用，要求三角色各自独立的外部签名器/密钥且 `key_id` 两两不同；外部签名器进程及其凭据管理由部署方负责（可对接独立签名服务、KMS/HSM 适配器或独立进程）；REST/MCP 与规则行为不变。
### 5.26 严格角色分离密钥策略（v0.5.26）

`scripts/fetch_audit_checkpoint.py` 角色分离强制策略扩展（运维侧脚本，不新增服务端接口）

- 策略开关：新增 `--witness-role-separation-policy {compat,strict}`，默认 `compat` 保持 v0.5.25 回退兼容行为；`strict` 在写入与只读校验两条路径均强制角色职责隔离。
- `strict` 写入：必须显式提供 `--witness-public-key`、`--witness-manifest-public-key`、`--witness-anchor-public-key`（配置 `--witness-anchor` 时），以及 `--witness-signing-key`、`--witness-manifest-signing-key`、`--witness-anchor-signing-key`（配置 `--witness-anchor` 时）；缺少任一角色材料时 CLI 退出码 2 并在 stderr 报 `--witness-role-separation-policy strict requires ...`，不拉取检查点、不创建归档或锚点；若 witness / manifest / anchor 私钥派生的 `key_id` 相同，报 `witness and manifest signing keys must be distinct`、`witness and anchor signing keys must be distinct` 或 `manifest and anchor signing keys must be distinct`，同样零写入。
- `strict` 只读校验：必须显式提供三类角色信任公钥列表（`--witness-public-key` / `--witness-manifest-public-key`，配置 `--witness-anchor` 时加 `--witness-anchor-public-key`），禁止回退共享列表；若归档中 witness 记录、清单侧车、外部锚点实际签名密钥存在复用，主校验 `valid=false` 并在 `errors` 追加 `witness role separation: manifest signing key matches witness signing key (...)`、`anchor signing key matches witness signing key (...)` 或 `anchor signing key matches manifest signing key (...)`；原签名校验字段仍按实际结果输出，便于定位是策略不合规而非签名伪造。
- 报告字段：verify-only 顶层与 `archives` 每项新增 `witness_role_separation_policy`（`compat` / `strict`）、`witness_role_separation_valid`（角色实际签名密钥是否两两不同）与 `witness_role_separation_errors`；`compat` 模式下即使 `valid=true` 也可通过 `witness_role_separation_valid=false` 识别仍在使用共享密钥的归档；采集摘要顶层新增同名三项字段。
- 库级约束：`verify_archive(..., witness_role_separation_policy="strict")` 缺少显式角色信任公钥时抛 `CheckpointError`；`ingest_checkpoint(..., witness_role_separation_policy="strict")` 在任何归档/镜像/锚点写入前校验信任列表、三把角色私钥存在性与 `key_id` 互异，违者抛 `CheckpointError` 且零写入。
- 兼容与边界：不改变任何文件格式、签名算法或服务端接口；v0.5.25 角色分离归档在 `strict` 下直接通过；v0.5.24 及更早共享 witness 密钥归档在 `compat` 下继续 `valid=true`，在 `strict` 下失败关闭；REST/MCP 与规则行为不变。

### 5.25 角色分离签名密钥与信任隔离（v0.5.25）

`scripts/fetch_audit_checkpoint.py` 签名密钥角色化扩展（运维侧脚本，不新增服务端接口）

- 角色签名私钥：`--witness-manifest-signing-key`（可省略参数时读取 `AUDIT_WITNESS_MANIFEST_SIGNING_KEY_PATH`）用于签发 `witness_history_manifest.sig` 清单侧车签名；`--witness-anchor-signing-key`（读取 `AUDIT_WITNESS_ANCHOR_SIGNING_KEY_PATH`）用于签发外部见证锚点嵌入签名；省略时各自回退复用 `--witness-signing-key`。提供任一角色私钥时必须同时提供 `--witness-signing-key`，否则 CLI 退出码 2（stderr 含 `--witness-manifest-signing-key requires --witness-signing-key` / `--witness-anchor-signing-key requires --witness-signing-key`，库级 `CollectorError`）。`witness.json` 与 `witness_history.jsonl` 始终由 `--witness-signing-key` 签发。
- 角色信任公钥：可重复 `--witness-manifest-public-key`、`--witness-anchor-public-key` 分别限定清单侧车与外部锚点验签所用的信任公钥集合；未提供某角色列表时该角色回退使用 `--witness-public-key`。提供显式角色列表后，该角色仅信任该列表中的公钥（写入路径另自动加入当前该角色活动签名公钥），不会从共享 witness 列表或其他角色列表借用公钥；`--verify-only` 按同一规则逐角色校验，显式角色列表配置错误即失败关闭。
- 角色信任预检与零写入：采集写入前分别验证既有 witness/历史（`--witness-public-key`）、清单侧车签名（清单角色信任）与既有外部锚点签名（锚点角色信任）；轮换角色密钥时若角色信任列表漏掉旧公钥，分别报 `witness history manifest signature verification failed` / `witness anchor signature check failed`，不写入归档、镜像或锚点。
- 吊销：`--witness-revoked-key-id` 统一作用于 witness、清单、锚点三类签名密钥；当前 witness、清单或锚点签名密钥被吊销时分别在写入前报 `witness signing key revoked`、`witness history manifest signing key revoked`、`witness anchor signing key revoked`，零写入。verify-only 同样按吊销列表拒绝任一角色已吊销密钥的签名。
- 摘要与报告：采集摘要 `witness` 中 `witness_key_id`、`history_manifest_signature_key_id`、`anchor_signature_key_id` 分别标识三类签名密钥，并新增 `manifest_signing_key_separated`、`anchor_signing_key_separated`（相对共享 witness 签名密钥是否独立；未产生对应签名对象时为 `null`）；verify 报告沿用 `witness_key_id`、`witness_history_manifest_signature_key_id`、`witness_anchor_signature_key_ids` 分别反映各角色实际验签密钥。
- 兼容与边界：未配置角色私钥与角色公钥时与 v0.5.24 完全一致（同一 witness 密钥签发三类对象）；v0.5.24 及更早归档/锚点在角色信任列表中保留其旧公钥即可继续验证与轮换；不改变任何文件格式或服务端接口，REST/MCP 与规则行为不变。

### 5.63 审计保留计划只读预览与段数策略签名绑定（v0.18.0）

`GET /api/v1/audit/retention/plan`（v0.18.0 新增）

- 权限与限流：与 `/api/v1/audit/verify` 一致——多租户模式仅 `admin` 可调用，`tenant` 返回 HTTP 403 / code `1005`；未启用鉴权时开放；不占用租户限流配额；只读操作，不写审计记录。
- 查询参数（均可选，非负整数）：`segments` 预览候选归档段数上限，`max_bytes` 预览候选归档总字节预算，`max_age_seconds` 预览候选归档年龄上限；未提供时使用当前进程配置。候选策略必须满足配置约束：`max_bytes>0` 要求 `AUDIT_MAX_BYTES>0` 且 `max_bytes >= AUDIT_MAX_BYTES`；`max_age_seconds>0` 要求 `AUDIT_MAX_BYTES>0`；非法参数返回 code `1002`（HTTP 200）。
- 数据字段：`generated_at`、`available`、`reason`、`current_policy`/`policy`（`segments`/`max_bytes`/`max_age_seconds`/`enabled`）、`overrides`、`audit_max_bytes`、`manifest_exists`/`manifest_valid`/`manifest_reason`、`manifest_update_required`/`manifest_changed_fields`、`disk_segments`、`active_segments`、`keep_segments`、`prune_segments`、`retained_bytes`、`prune_bytes`、`current_retained_bytes`、`retained_from_seq`、`retained_from_prev_hash`、`over_budget`、`over_age`。`manifest_update_required=true` 表示执行轮转/对账/启动收敛时将改写签名保留清单；`keep_segments` 与 `prune_segments` 是应用候选策略后的保留/待清理归档段文件名。
- 失败与只读行为：`available=false` 时 `reason` 给出原因（审计路径未配置、保留清单无效、活动归档段缺失等），不会改动文件或删除任何段；但候选参数本身非法仍返回 400。预览不会创建缺失的保留清单、不会更新清单 `mtime`/字节、不会改变 `retention_pruned_segments`/`retention_pruned_bytes` 计数；真正执行仍由下一次轮转、写入前对账或启动期 `run_startup_retention()` 完成。
- 签名清单段数绑定：保留清单新增 `policy_segments` 字段并纳入 HMAC/Ed25519 签名；旧 v0.15/v0.16/v0.17 清单缺少该字段时验证仍兼容（`manifest_policy_segments=null`），下一次轮转/对账/启动自动升级写入；若字段存在但不是非负整数（含布尔、字符串、浮点、负数）报 `retention manifest segment fields malformed` 并失败关闭。`verify` 与离线证据包校验交叉核对 `policy_segments` 与 `manifest_policy_segments`。
- 边界：计划基于当前文件系统快照与进程系统时钟估算，执行前若有新轮转、外部增删段或并发写入，结果可能变化；预览不替代真正对账/裁剪，也不触发执行（定时执行由 v0.20.0 的 `AUDIT_RETENTION_AUTO_INTERVAL_SECONDS` 周期自动对账或外部调度完成）；候选策略只影响本次预览，不修改进程环境变量或正在运行的服务配置。

### 5.64 运行时审计保留对账（v0.19.0）

`POST /api/v1/audit/retention/reconcile`（v0.19.0 新增）

- 权限与限流：与 `/api/v1/audit/retention/plan` 一致——多租户模式仅 `admin` 可调用，`tenant` 返回 HTTP 403 / code `1005`；未启用鉴权时开放；不占用租户限流配额；不写审计记录（不增加 `records_written`、不推进审计链 `last_seq`）。
- 请求：无请求体、无查询参数；不接受候选策略覆盖，始终使用当前进程保留配置 `AUDIT_RETENTION_SEGMENTS`/`AUDIT_RETENTION_MAX_BYTES`/`AUDIT_RETENTION_MAX_AGE_SECONDS`（与 `AUDIT_MAX_BYTES` 的约束校验保持一致）。
- 行为：在审计文件锁内串行执行一次与轮转/启动收敛相同的对账：先计算对账前保留计划，写入/升级签名保留清单并裁剪超限归档段与未登记残留孤儿段，再计算对账后保留计划；对账幂等，无变更时不重写清单（清单字节与 `mtime` 不变）。
- 成功数据字段：`checked_at`、`available`（成功为 `true`）、`reason`（成功为 `"ok"`）、`current_policy`（`segments`/`max_bytes`/`max_age_seconds`/`enabled`）、`changed`（`manifest_updated` 或裁剪段数/字节数 `>0`）、`manifest_updated`、`pruned_segments`、`pruned_bytes`、`pruned_segment_names`、`before_plan`、`after_plan`（均为 `retention_plan()` 结构，包含 `keep_segments`/`prune_segments`/`manifest_update_required`/`manifest_changed_fields`/`retained_bytes`/`retained_from_seq`/`over_budget`/`over_age` 等）。
- 未配置审计路径：返回 HTTP 200 / code `0`，`available=false`、`reason="audit path not configured"`、`changed=false`、`manual_retention_*` 统计不变。
- 失败映射：保留清单无效/篡改、配置约束非法、审计未启用或对账执行失败返回 HTTP 503 / code `1010`（`data=null`，`msg` 为脱敏错误原因）；同时 `manual_retention_error` 置为错误文本，`/healthz` 返回 `degraded`、`/readyz` 返回 503；修复后下一次成功对账清零 `manual_retention_error` 并恢复健康。
- 状态与指标：`/api/v1/audit/status` 新增 `manual_retention_checked`/`manual_retention_checked_at`/`manual_retention_pruned_segments`/`manual_retention_pruned_bytes`/`manual_retention_manifest_updated`/`manual_retention_error`；`/metrics` 新增 `ecommerce_compliance_audit_manual_retention_checked`、`ecommerce_compliance_audit_manual_retention_pruned_segments`、`ecommerce_compliance_audit_manual_retention_pruned_bytes`、`ecommerce_compliance_audit_manual_retention_manifest_updated`。
- 边界：对账基于调用时的文件系统快照与进程系统时钟，并发写入/轮转会在锁内串行化；手动对账不改变进程环境变量或保留策略配置，不替代外部定时调度，预览能力仍由 `GET /api/v1/audit/retention/plan` 提供。

### 5.65 审计保留周期自动对账（v0.20.0）

`AUDIT_RETENTION_AUTO_INTERVAL_SECONDS`（v0.20.0 新增，非负整数秒，默认 `0` 关闭；非法值按 `0` 处理，与 `AUDIT_RETENTION_*` 解析规则一致）；不新增 HTTP 端点。

- 调度：间隔 `>0` 且审计路径已配置并启用时，API 与 MCP 在启动期预检/存储检查/启动收敛与生产配置校验通过后调用 `AuditLog.start_auto_retention_scheduler()` 启动名为 `audit-retention-auto` 的守护线程；线程等待一个间隔后调用 `AuditLog.auto_reconcile_retention()`，之后按周期重复。API lifespan 退出与 MCP 测试重置时调用 `stop_auto_retention_scheduler()` 置停止事件并等待线程退出。多进程（API/MCP 容器）同时启用时共用审计 `.lock` 跨进程文件锁串行，对账逻辑幂等，后到进程观察到无变更时不重写清单。
- 行为：与手动对账完全一致，按当前进程保留配置（`AUDIT_RETENTION_SEGMENTS`/`AUDIT_RETENTION_MAX_BYTES`/`AUDIT_RETENTION_MAX_AGE_SECONDS`）写入/升级签名保留清单、裁剪超限归档段与未登记残留孤儿段；无变更时幂等（清单字节与 `mtime` 不变）；不写审计记录、不占租户限流配额、不修改 `manual_retention_*` 统计。`auto_reconcile_retention()` 返回结构与 `reconcile_retention()` 相同（`checked_at`/`available`/`reason`/`current_policy`/`changed`/`manifest_updated`/`pruned_segments`/`pruned_bytes`/`pruned_segment_names`/`before_plan`/`after_plan`）。
- 成功统计：`/api/v1/audit/status` 新增 `auto_retention_enabled`（间隔 `>0`）、`auto_retention_interval_seconds`、`auto_retention_scheduler_running`、`auto_retention_runs`（本进程尝试总次数，含失败）、`auto_retention_failures`、`auto_retention_consecutive_failures`、`auto_retention_checked`、`auto_retention_checked_at`（最近一次尝试时间）、`auto_retention_succeeded_at`（最近一次成功时间）、`auto_retention_changed`、`auto_retention_pruned_segments`、`auto_retention_pruned_bytes`、`auto_retention_manifest_updated`、`auto_retention_manifest_updates`（本进程成功改写/升级清单次数）、`auto_retention_error`。
- 失败映射与健康语义：保留清单无效/篡改、配置约束非法、审计未启用或对账执行失败时，增加 `auto_retention_runs`/`auto_retention_failures`/`auto_retention_consecutive_failures`，记录 `auto_retention_error`，`/healthz` 返回 `degraded`、`/readyz` 返回 503（`audit_healthy=0`）；后台线程捕获 `AuditRetentionError` 后继续等待下一周期，不退出；下一周期成功对账清零 `auto_retention_consecutive_failures` 与 `auto_retention_error` 并恢复健康。直接调用 `auto_reconcile_retention()` 时同步抛出 `AuditRetentionError`。审计路径未配置时直接调用返回 `available=false`/`reason="audit path not configured"` 且不改变 `auto_retention_*` 统计，调度器不启动；未配置审计路径且设置间隔的启动行为由现有生产配置校验兜底。
- 指标：`/metrics` 新增 `ecommerce_compliance_audit_auto_retention_enabled`、`ecommerce_compliance_audit_auto_retention_interval_seconds`、`ecommerce_compliance_audit_auto_retention_scheduler_running`、`ecommerce_compliance_audit_auto_retention_runs_total`、`ecommerce_compliance_audit_auto_retention_failures_total`、`ecommerce_compliance_audit_auto_retention_consecutive_failures`、`ecommerce_compliance_audit_auto_retention_pruned_segments`、`ecommerce_compliance_audit_auto_retention_pruned_bytes`、`ecommerce_compliance_audit_auto_retention_manifest_updates_total`、`ecommerce_compliance_audit_auto_retention_last_manifest_updated`。
- 边界：间隔以进程单调等待事件计时（`threading.Event.wait`），不保证严格整点；每个 API/MCP 进程各自维护本进程统计与指标，跨进程实际清理以共享文件锁和磁盘结果为准；进程暂停、重启或退出期间不执行自动对账，重启后先由启动期 `run_startup_retention()` 收敛再进入周期调度；自动对账与手动对账共用保留清单与错误健康语义（任一错误均使健康检查降级直到对应下一次成功）；不替代外部监控与告警。

### 5.66 审计保留自动调度健康看门狗与运行时观测（v0.21.0）

`AUDIT_RETENTION_AUTO_OVERDUE_GRACE_SECONDS`（v0.21.0 新增，非负整数秒，默认 `300`；空值按 `300`，非法值按 `0` 处理）；不新增 HTTP 端点。

- 调度时间线：`start_auto_retention_scheduler()` 成功时在启动线程前写入首周期截止时间与 `auto_retention_scheduler_started_at`；调度线程每轮以 `threading.Event.wait` 等待到截止时间，开始执行时写入 `auto_retention_last_started_at`，在 `finally` 中按单调时钟计算并写入 `auto_retention_last_duration_seconds`（失败或异常也记录），随后写入下一周期 `auto_retention_next_run_at` 与内部单调截止时间。对账等待或执行阻塞期间保留本轮原定截止时间，用于计算 `overdue`。
- 状态字段：`/api/v1/audit/status` 在 v0.20.0 的 `auto_retention_*` 字段之外新增 `auto_retention_scheduler_expected`（`auto_retention_interval_seconds>0` 且审计路径已配置并启用）、`auto_retention_scheduler_degraded`、`auto_retention_scheduler_started_at`、`auto_retention_overdue`、`auto_retention_overdue_grace_seconds`、`auto_retention_last_started_at`、`auto_retention_last_duration_seconds`（首次周期完成前为 `null`，之后为保留 6 位小数的非负秒数）、`auto_retention_next_run_at`（UTC ISO-8601；未启动、从未启动或正常停止后为 `null`）。
- 判定语义：`auto_retention_overdue=true` 当且仅当 `expected=true`、调度器曾成功启动、内部单调截止时间非空且 `monotonic_now > next_run_monotonic + grace_seconds`；`auto_retention_scheduler_degraded=true` 当且仅当 `expected=true`、曾成功启动且（`auto_retention_scheduler_running=false` 或 `auto_retention_overdue=true`）。从未启动的 `AuditLog` 实例（如单元测试直接构造）不标记退化；正常停止调度后因 `expected=true` 且线程不再运行而标记退化；停止等待超时且线程仍存活时保留线程引用和原截止时间，继续暴露 `running=true` 并在超过宽限期后标记 `overdue=true`。
- 健康语义：`auto_retention_scheduler_degraded=true` 使 `AuditLog.status()["healthy"]=false`，`/healthz` 的 `audit.healthy=false` 且 `status="degraded"`、`/readyz` 返回 503；线程恢复运行或下一周期完成后 `overdue` 清零并恢复健康。`/healthz` 的 `audit` 概要仍保持 `enabled`/`configured`/`healthy`/`fail_closed` 四字段不变。
- 指标：`/metrics` 新增 `ecommerce_compliance_audit_auto_retention_scheduler_degraded`、`ecommerce_compliance_audit_auto_retention_overdue`、`ecommerce_compliance_audit_auto_retention_overdue_grace_seconds`、`ecommerce_compliance_audit_auto_retention_last_duration_seconds`（无周期记录时为 `0.000000`）；原有 10 个自动对账指标保持兼容。
- 边界：`overdue` 判定使用进程单调时钟，不受系统墙钟前跳影响；`next_run_at` 为写入截止时间时按墙钟换算的 UTC 展示值，仅用于观测；`grace_seconds=0` 时周期进入执行即触发 `overdue`（严格模式）。生产默认 `AUDIT_RETENTION_AUTO_INTERVAL_SECONDS=0` 时 `expected=false`、`degraded=false`，不改变既有健康行为；不替代外部监控告警，调度器阻塞本身仍依赖调用方/探针读取健康状态发现。`status()`/`health()` 中的吊销列表刷新为非阻塞（拿不到 `_crypto_lock` 时跳过本轮刷新），避免自动对账线程持锁阻塞在文件锁或慢 I/O 上时连带卡住 `/healthz`、`/readyz` 与 `/api/v1/audit/status`，确保看门狗退化可被观测。

### 5.67 自动对账有界锁等待与锁竞争观测（v0.22.0）

`AUDIT_RETENTION_AUTO_LOCK_TIMEOUT_SECONDS`（v0.22.0 新增，非负整数秒，默认 `30`；空值按 `30`，非法值按 `0` 处理；`0` 禁用超时、保持无限等待）；不新增 HTTP 端点。

- 适用范围：仅自动对账路径 `AuditLog.auto_reconcile_retention()` 使用有界锁等待；手动对账 `reconcile_retention()`、启动收敛 `run_startup_retention()`、审计追加/轮转/锚点更新/校验等路径保持原有阻塞锁语义不变。
- 行为：`timeout_seconds>0` 时，自动对账以非阻塞方式轮询等待审计 `.lock` 跨进程文件锁（POSIX `fcntl.flock(LOCK_EX|LOCK_NB)`、Windows `msvcrt.locking(LK_NBLCK)`，轮询间隔不超过 50ms），等待超过配置秒数仍未取得锁则抛出 `AuditLockTimeoutError`（`AuditRetentionError` 子类，错误文本 `audit retention lock wait timed out after {timeout:g}s`）。超时记为本轮自动对账失败：`auto_retention_runs`/`auto_retention_failures`/`auto_retention_consecutive_failures` 递增、`auto_retention_error` 记录超时文本、`auto_retention_lock_timeouts` 递增，`/healthz` 降级、`/readyz` 返回 503；后台调度线程捕获 `AuditRetentionError` 后继续等待下一周期重试，锁释放后的下一周期成功对账清零 `auto_retention_consecutive_failures` 与 `auto_retention_error` 并恢复健康，累计 `auto_retention_lock_timeouts` 与 `auto_retention_failures` 保留。`timeout_seconds=0` 时自动对账不启用超时，保持阻塞等待；其他路径在 Windows 也统一为非阻塞轮询等待（50ms），确保阻塞语义不因 `msvcrt.LK_LOCK` 约 10 秒后抛 `EDEADLK` 而中断。
- 状态字段：`/api/v1/audit/status` 新增 `auto_retention_lock_timeout_seconds`（当前配置值）、`auto_retention_lock_timeouts`（本进程自动对账锁等待超时累计次数）、`auto_retention_last_lock_wait_seconds`（最近一次自动对账尝试等待内置锁与跨进程文件锁的总耗时，6 位小数；首次尝试前或仅发生 `retention_error`/审计未启用等早期失败时为 `null`，超时失败也记录实际等待耗时）。`auto_reconcile_retention()` 成功返回结构新增 `lock_wait_seconds`（6 位小数；旧字段保持兼容）。
- 指标：`/metrics` 新增 `ecommerce_compliance_audit_auto_retention_lock_timeout_seconds`（gauge，当前配置值，无周期记录时为 `0`）、`ecommerce_compliance_audit_auto_retention_lock_timeouts_total`（counter）、`ecommerce_compliance_audit_auto_retention_last_lock_wait_seconds`（gauge，无记录时为 `0.000000`）；原有自动对账与看门狗指标保持兼容。
- 边界：锁等待耗时包含等待进程内 `_crypto_lock`/实例锁与跨进程审计文件锁的时间，不包含对账读写本身耗时；超时后本轮不会修改保留清单或裁剪归档段；超时失败与看门狗退化相互独立（周期在超时后正常返回并进入下一轮等待时 `overdue=false`、`scheduler_degraded=false`，但仍因 `auto_retention_error` 触发健康降级）；若锁超时配置大于调度周期 + 宽限期，等待期间看门狗仍可能先报告 `overdue=true`/`scheduler_degraded=true`；不替代外部监控告警。

### 5.68 自动对账全路径统一锁超时预算与分阶段锁等待观测（v0.23.0）

复用 `AUDIT_RETENTION_AUTO_LOCK_TIMEOUT_SECONDS`（v0.23.0 起作为自动对账锁等待的统一总预算，非负整数秒，默认 `30`；`0` 禁用超时并保持无限等待，覆盖全部三个阶段）；不新增环境变量与 HTTP 端点。

- 统一预算：自动对账从进入锁等待开始建立单调时钟截止时间 `deadline = now + timeout`，依次获取进程内 `_crypto_lock`（`crypto` 阶段）、进程内审计实例锁 `_lock`（`instance` 阶段）、跨进程审计 `.lock` 文件锁（`file` 阶段）共用同一预算；后一阶段只能使用剩余预算，剩余 `<=0` 时仅立即尝试一次。任一阶段在截止时间前未取得锁即抛出 `AuditLockTimeoutError`（`AuditRetentionError` 子类，错误文本仍为 `audit retention lock wait timed out after {timeout:g}s`，展示完整配置预算而非阶段剩余值）；已取得的进程内锁在异常退出时按逆序释放，`file` 阶段超时不会修改保留清单或裁剪归档段。`timeout_seconds=0` 时三个阶段均保持阻塞等待（与 v0.22.0 禁用超时语义一致）。
- 失败与恢复：任一阶段超时与 v0.22.0 相同，记为本轮自动对账失败（`auto_retention_runs`/`auto_retention_failures`/`auto_retention_consecutive_failures`/`auto_retention_lock_timeouts` 递增、记录 `auto_retention_error`、`/healthz` 降级、`/readyz` 503），后台调度线程继续下一周期并在成功对账后清零连续失败与错误、恢复健康，累计超时保留；其余审计路径（手动对账、启动收敛、追加/轮转/锚点/校验）仍保持原有阻塞锁语义。
- 状态字段：`/api/v1/audit/status` 新增 `auto_retention_last_crypto_lock_wait_seconds`、`auto_retention_last_instance_lock_wait_seconds`、`auto_retention_last_file_lock_wait_seconds`（最近一次进入锁等待的自动对账尝试中各阶段等待秒数，6 位小数；未到达的阶段为 `null`；首次尝试前、早期失败（`retention_error`/审计未启用）或审计路径未配置时保持 `null` 且不改写上一次值；超时失败也记录已到达阶段耗时）。`auto_retention_last_lock_wait_seconds` 继续表示最近一次尝试的总锁等待耗时，约等于三个阶段等待之和（含阶段间微小开销）；`auto_reconcile_retention()` 返回结构不变。
- 指标：`/metrics` 新增 `ecommerce_compliance_audit_auto_retention_last_crypto_lock_wait_seconds`、`ecommerce_compliance_audit_auto_retention_last_instance_lock_wait_seconds`、`ecommerce_compliance_audit_auto_retention_last_file_lock_wait_seconds`（gauge，无记录时为 `0.000000`）；原有自动对账、锁超时与看门狗指标保持兼容。
- 边界：阶段等待仅统计获取锁的耗时，不包含对账读写/签名/裁剪 I/O；超时由各阶段获取前的截止时间判断，系统调度抖动可能带来毫秒级超出；`crypto` 阶段为进程内 `RLock`（吊销列表/签名相关临界区），`instance` 阶段为同路径审计实例共享的进程内锁，`file` 阶段为跨进程 `.lock`；`timeout_seconds=0` 时若进程内锁长期被占用，自动对账线程会保持阻塞等待（由看门狗与外部探针观测），需按业务周期显式配置合适的超时预算；不替代外部监控告警。

### 5.69 自动对账调度随机抖动与连续失败指数退避（v0.24.0）

新增两个可选环境变量（API/API 侧 `AuditLog` 与 MCP 进程同样生效，均默认关闭、保持 v0.23.0 行为兼容）：

- `AUDIT_RETENTION_AUTO_JITTER_SECONDS`：非负整数秒，默认/空值/非法值按 `0` 处理（关闭）。每次调度等待在基础间隔或退避延迟上叠加 `random.uniform(0.0, jitter_seconds)` 随机秒数，用于降低多进程同时唤醒争用。
- `AUDIT_RETENTION_AUTO_BACKOFF_MAX_SECONDS`：非负整数秒，默认/空值/非法值按 `0` 处理（关闭）。连续失败次数 `n>0` 且上限 `>0` 时，基础延迟为 `min(interval * 2^n, max(interval, backoff_max))`（指数上限 30，避免溢出）；首次失败即为 `2 * interval`，上限低于基础间隔时仍保持基础间隔、不缩短；成功对账后 `consecutive_failures` 清零，下一次调度恢复基础间隔。
- 实际等待：每次调度实际等待为 `base + jitter`，看门狗 `auto_retention_next_run_monotonic`/`next_run_at` 使用含抖动与退避的实际延迟计算，因此退避/抖动后的等待不会被误判 `overdue`/`scheduler_degraded`。调度器启动时同样应用抖动；停止调度时清除 `auto_retention_next_delay_seconds` 与 `auto_retention_backoff_active`，但保留 `auto_retention_last_jitter_seconds` 作为最近一次调度记录。
- 状态字段：`/api/v1/audit/status` 新增 `auto_retention_jitter_seconds`（当前配置）、`auto_retention_backoff_max_seconds`（当前配置）、`auto_retention_next_delay_seconds`（当前调度实际等待秒数，6 位小数；未启用/停止/无路径为 `null`）、`auto_retention_last_jitter_seconds`（最近一次调度应用的抖动秒数，6 位小数；尚未调度或早期失败回滚为 `null`）、`auto_retention_backoff_active`（当前调度等待是否处于失败退避，布尔）。
- 指标：`/metrics` 新增 `ecommerce_compliance_audit_auto_retention_jitter_seconds`、`ecommerce_compliance_audit_auto_retention_backoff_max_seconds`、`ecommerce_compliance_audit_auto_retention_next_delay_seconds`、`ecommerce_compliance_audit_auto_retention_last_jitter_seconds`、`ecommerce_compliance_audit_auto_retention_backoff_active` 共 5 个 gauge（无记录时数值为 `0`/`0.000000`）；原有自动对账、锁超时、统一锁预算与看门狗指标保持兼容。
- 边界：抖动为进程内独立随机，不提供跨进程协调或严格错峰保证；退避仅作用于自动对账调度等待间隔，不改变单轮对账的锁超时预算、保留清单与审计链格式；`threading.Event.wait` 为尽力等待，实际唤醒可能受系统调度影响；不替代外部监控告警。

### 5.70 自动对账调度运行历史与失败恢复观测（v0.25.0）

新增可选环境变量 `AUDIT_RETENTION_AUTO_HISTORY_SIZE`（非负整数，默认 `20`；空值按 `20`，非法值按 `0` 处理；`0` 关闭进程内运行历史；超过 `200` 按 `200` 截断）；API 与 MCP 进程同样生效，不新增 HTTP 端点。

- 运行历史：每次 `AuditLog.auto_reconcile_retention()` 成功或失败后，在进程内环形缓冲追加一条记录；`auto_retention_recent_runs` 按完成时间由新到旧返回（最多 `auto_retention_history_size` 条）。每条记录字段：`run`（本进程自动对账序号，与 `auto_retention_runs` 一致）、`started_at`、`finished_at`、`duration_seconds`（6 位小数）、`outcome`（`success`/`failure`）、`changed`、`pruned_segments`、`pruned_bytes`、`manifest_updated`、`lock_wait_seconds`（未进入锁等待为 `null`）、`lock_timed_out`（是否因锁超时失败）、`consecutive_failures`（本轮结束后的连续失败次数，成功为 `0`）、`error`（失败错误文本，成功为 `null`）。历史仅保存在内存，重启清空；`history_size=0` 时不记录历史，但其余统计与恢复计数照常更新。
- 失败恢复观测：`auto_retention_recoveries` 记录“此前连续失败次数 `>0` 且本轮成功”的恢复次数（仅在首次成功后递增一次，之后连续成功不重复计数）；`auto_retention_last_failure_at`、`auto_retention_last_failure_error` 保存最近一次失败完成时间与错误文本，后续成功恢复不清空，直到下一次失败覆盖；`auto_retention_error` 仍在成功恢复后清零。
- 状态字段：`/api/v1/audit/status` 新增 `auto_retention_history_size`（当前配置容量）、`auto_retention_recent_runs`（新到旧历史数组）、`auto_retention_recoveries`、`auto_retention_last_failure_at`、`auto_retention_last_failure_error`；原有 `auto_retention_*` 字段语义和健康检查行为保持不变。
- 指标：`/metrics` 新增 `ecommerce_compliance_audit_auto_retention_history_size`（gauge，配置容量）、`ecommerce_compliance_audit_auto_retention_history_entries`（gauge，当前历史条数）、`ecommerce_compliance_audit_auto_retention_recoveries_total`（counter，本进程失败后恢复次数）；原有自动对账、看门狗、锁等待与调度抖动/退避指标保持兼容。
- 边界：运行历史为进程内、有界、非持久化诊断数据，不写入审计日志或保留清单，不改变对账锁语义、裁剪结果、签名保留清单格式与审计链哈希格式；错误文本可能含路径等本地诊断信息，状态端点按现有鉴权仅 `admin` 可读；不替代外部监控告警与集中日志。

### 5.71 自动对账调度运行时暂停/恢复控制（v0.26.0）

新增管理端端点（无请求体；多租户模式仅 `admin`，`tenant` 返回 HTTP 403 / code `1005`；未启用鉴权时开放；不占租户限流配额、不写审计记录、不推进审计链）：

- `POST /api/v1/audit/retention/auto/pause`：暂停运行中的自动审计保留调度。若自动调度未启用（`AUDIT_RETENTION_AUTO_INTERVAL_SECONDS=0`、未配置审计路径或审计未启用）或调度线程未运行，返回 HTTP 409 / code `1011`（`data=null`，不改状态、不降级健康检查）。成功时：`auto_retention_paused=true`、记录 `auto_retention_paused_at`、`auto_retention_pauses` 递增、清空 `auto_retention_next_run_at`/`auto_retention_next_delay_seconds` 与 `auto_retention_backoff_active`；后台线程保留在条件变量等待（`auto_retention_scheduler_running=true`），不再执行周期对账，也不上报 `auto_retention_overdue`/`auto_retention_scheduler_degraded`，`/healthz` 与 `/readyz` 保持健康。重复暂停幂等返回 `changed=false`、`reason="already paused"`，不重复计数。若暂停时恰有一轮对账正在执行，该轮允许完成并更新统计/运行历史，但结束后不再调度下一周期，直到恢复。
- `POST /api/v1/audit/retention/auto/resume`：恢复已暂停的自动调度。成功时：`auto_retention_paused=false`、清空 `auto_retention_paused_at`、记录 `auto_retention_last_resumed_at`、`auto_retention_resumes` 递增，按当前 `auto_retention_consecutive_failures` 对应的指数退避与 `AUDIT_RETENTION_AUTO_JITTER_SECONDS` 重新计算并写入下一周期截止时间（保留既往失败计数与恢复统计），随后唤醒后台线程。未暂停时幂等返回 `changed=false`、`reason="not paused"`，不重排既有下一周期、不递增恢复计数。未启用自动调度或线程未运行时同样返回 HTTP 409 / code `1011`。
- 成功响应 `data` 字段：`available`（`true`）、`changed`（本次是否发生状态切换）、`reason`（`paused`/`already paused`/`resumed`/`not paused`）、`scheduler_running`、`paused`、`paused_at`、`last_resumed_at`、`pauses`、`resumes`、`next_run_at`、`next_delay_seconds`、`backoff_active`。
- 状态字段：`/api/v1/audit/status` 新增 `auto_retention_paused`、`auto_retention_paused_at`（未暂停为 `null`）、`auto_retention_last_resumed_at`、`auto_retention_pauses`、`auto_retention_resumes`；暂停状态下 `auto_retention_scheduler_expected` 与 `auto_retention_scheduler_running` 仍为 `true`、`auto_retention_scheduler_degraded` 与 `auto_retention_overdue` 为 `false`、`healthy=true`；进程重启或调度停止时清空暂停状态但保留进程内暂停/恢复计数。
- 指标：`/metrics` 新增 `ecommerce_compliance_audit_auto_retention_paused`（gauge，1 表示当前已暂停）、`ecommerce_compliance_audit_auto_retention_pauses_total`（counter）、`ecommerce_compliance_audit_auto_retention_resumes_total`（counter）；原有自动对账、运行历史、恢复观测、看门狗、锁超时与调度抖动/退避指标保持兼容。
- 边界：暂停/恢复控制仅作用于当前 API 或 MCP 进程内的自动调度线程（单进程内存状态），不跨进程同步、不持久化、不改变环境变量配置；需要暂停全部进程时须分别调用各进程的管理端点或停止进程；暂停期间手动 `POST /api/v1/audit/retention/reconcile`、启动期收敛与正常审计写入不受影响；不替代外部监控告警。

### 5.72 自动对账控制状态持久化与跨进程同步（v0.27.0）

新增可选环境变量 `AUDIT_RETENTION_AUTO_CONTROL_PATH`（去空格后空值表示关闭，默认保持 v0.26.0 进程内行为；`docker-compose.yml` 与 `docker-compose.prod.yml` 默认 `/data/audit-auto-control.json`，API/MCP 共享 `/data` 卷）。控制状态文件路径不得与审计日志、保留清单、锚点或锚点历史路径冲突，冲突时初始化抛 `ValueError` 拒绝启动。

- 共享状态 JSON：`version=1`、`sequence`（非负整数，单调递增）、`paused`（布尔）、`paused_at`（暂停时非空、未暂停为 `null`）、`last_resumed_at`、`updated_at`（非空字符串）；格式或字段约束非法视为无效状态。
- 持久化与命令串行：状态文件以同目录临时文件 + `flush` + `fsync` + `os.replace` + 目录 `fsync` 原子写入；暂停/恢复命令通过同目录 `<文件名>.lock` 跨进程文件锁串行，每次实际状态切换写入 `sequence+1` 的新状态。
- 跨进程同步与重启恢复：配置控制文件时后台调度线程每约 `0.25s` 轮询同步状态文件，暂停/恢复可被其它 API/MCP 进程观测；暂停期间不执行周期对账且不报 `auto_retention_overdue`/`auto_retention_scheduler_degraded`；恢复按本进程当前连续失败退避与抖动重新计算下一周期。进程启动时加载共享状态，若已持久化暂停则线程启动后保持暂停且不安排下一周期；启动加载不递增本进程 `pauses`/`resumes` 计数，运行期观测到状态切换时按本进程视角递增一次。
- 失败关闭：控制状态文件损坏、字段非法、序号回滚、命令路径已观测到文件后缺失或写入失败时，暂停/恢复端点返回 HTTP 503 / code `1010`（`data=null`），记录 `auto_retention_control_sync_errors` 与 `auto_retention_control_last_sync_error` 且不覆盖原状态文件、不改变本地暂停状态；启动加载到损坏/非法/回滚状态时抛 `AuditRetentionError` 拒绝启动调度；后台轮询同步失败仅记录错误不中断调度线程，状态文件修复且序号不回退后自动恢复同步并清空 `last_sync_error`（累计错误计数保留）。
- 成功响应 `data` 在 5.71 的 12 个字段基础上新增 `control_shared`（是否配置共享控制文件）与 `control_sequence`（本进程已应用状态序号），共 14 个字段。
- 状态字段：`/api/v1/audit/status` 新增 `auto_retention_control_shared`、`auto_retention_control_sequence`、`auto_retention_control_sync_errors`、`auto_retention_control_last_sync_error`；状态端点读取前尽力同步共享状态。
- 指标：`/metrics` 新增 `ecommerce_compliance_audit_auto_retention_control_shared`（gauge）、`ecommerce_compliance_audit_auto_retention_control_sequence`（gauge）、`ecommerce_compliance_audit_auto_retention_control_sync_errors_total`（counter）。
- 边界：序号防回滚基于状态文件内 `sequence` 与本进程已应用序号（非外部签名锚）；文件被删除后新建低序号会被拒绝，恢复需写入不低于当前已应用序号的有效状态；调度同步采用文件 stat 指纹 + `0.25s` 轮询（非实时事件通知）；状态文件所在卷需支持原子 rename 与目录 `fsync`（Windows 开发环境跳过目录 `fsync`）；未配置该环境变量时完全保持 v0.26.0 行为；不改变检测规则、REST/MCP 业务字段、对账锁语义、保留清单与审计链哈希格式。

### 5.73 共享控制状态 Ed25519 签名与密钥轮换/吊销（v0.28.0）

不新增环境变量。复用审计 Ed25519 签名配置（`AUDIT_SIGNING_PRIVATE_KEY_PATH`/`AUDIT_SIGNING_PRIVATE_KEY`、`AUDIT_SIGNING_KEY_ID`、`AUDIT_SIGNING_TRUSTED_PUBLIC_KEYS`/`_PATH`、`AUDIT_SIGNING_REVOKED_KEY_IDS` 与签名吊销列表）：

- 签名必需判定：只要配置了 Ed25519 签名私钥、信任公钥/信任库或吊销列表，共享控制状态文件就必须带合法 Ed25519 签名；未配置任何 Ed25519 签名/信任/吊销配置时完全保持 v0.27.0 无签名兼容行为（但读到带签名字段的状态文件仍失败关闭，报 `signature verification unavailable`）。
- 状态文件签名字段：`signature_algorithm="ed25519"`、`key_id`（签名者 key id）、`public_key`（签名者原始公钥 Base64）与 `signature`（对除 `signature` 外全部字段的规范 JSON 计算的 Ed25519 签名，算法与审计锚点一致）。状态文件原子写入前按当前进程私钥签名；未配置私钥但配置信任公钥的只读验证进程可以加载并校验状态，但暂停/恢复写入必须失败关闭（`signing key unavailable`）。
- 验签与失败关闭：读取、启动加载、后台轮询同步与暂停/恢复命令均先校验签名；覆盖字段篡改报 `signature invalid`，缺少签名报 `signature missing`，算法不符报 `signature algorithm mismatch`，未知签名者报 `signing key mismatch`，公钥不符报 `public key mismatch`，签名者已被静态或热加载吊销列表吊销报 `signing key revoked`。失败时暂停/恢复端点返回 HTTP 503 / code `1010`，不覆盖状态文件、不改变本地暂停状态，并记录 `auto_retention_control_sync_errors` 与 `auto_retention_control_last_sync_error`；启动加载失败抛 `AuditRetentionError` 拒绝启动调度；后台同步失败仅记录错误，修复合法签名状态后自动恢复。
- 密钥轮换：当前签名私钥签发的状态由当前公钥验证；历史状态或在轮换窗口由旧私钥签发的状态，通过 `AUDIT_SIGNING_TRUSTED_PUBLIC_KEYS` 信任旧公钥验证；状态文件 `key_id` 与公钥必须匹配当前密钥或信任库中的同一项，签名覆盖 `key_id`/`public_key`；签发进程必须持有对应私钥。已被吊销的旧签名者即使仍在信任库中也拒绝验证。
- 响应与状态字段：暂停/恢复成功响应在 v0.27.0 的 14 个字段基础上新增 `control_signature_required`、`control_signed`（最近一次已验证/已写入状态是否带合法 Ed25519 签名）与 `control_signature_key_id`（最近一次验证/写入状态的签名 key id，无签名为 `null`），共 17 个字段。`/api/v1/audit/status` 新增 `auto_retention_control_signature_required`、`auto_retention_control_signed`、`auto_retention_control_signature_key_id`。
- 指标：`/metrics` 新增 `ecommerce_compliance_audit_auto_retention_control_signature_required`（gauge）与 `ecommerce_compliance_audit_auto_retention_control_signed`（gauge）；原共享控制指标保持兼容。
- 边界：签名保护控制状态内容完整性、签名者身份、轮换与吊销；v0.27.0 的进程内序号防回滚仍只基于文件内 `sequence` 与本进程已应用序号，整份旧签名状态在进程重启后回放仍需外部单调锚/WORM 补充，不在本版范围内；签名配置缺失/损坏时按既有审计签名错误失败关闭；未配置 Ed25519 时保持 v0.27.0 行为；不改变检测规则、REST/MCP 业务字段、对账锁语义、保留清单与审计链哈希格式。

### 5.74 共享控制状态追加式单调锚链与回滚检出（v0.29.0）

新增可选环境变量 `AUDIT_RETENTION_AUTO_CONTROL_ANCHOR_PATH`（去空格后空值表示关闭，默认保持 v0.28.0 行为；`docker-compose.yml` 与 `docker-compose.prod.yml` 默认 `/data/audit-auto-control.anchor.jsonl`，API/MCP 共享 `/data` 卷；必须与 `AUDIT_RETENTION_AUTO_CONTROL_PATH` 同时配置，仅配置锚路径时配置错误并失败关闭）。锚链路径不得与控制状态文件、控制状态锁文件、审计日志、保留清单、锚点、锚点历史或外部见证路径冲突，冲突时初始化抛 `ValueError` 拒绝启动或标记配置错误失败关闭。

- 锚链格式：每行一个 JSON 对象，依次含 `version=1`、`history_seq`（从 1 逐条 +1）、`prev_hash`（首条为 64 个 `0`，后续为前一条 `entry_hash`）、`sequence`（控制状态序号，逐条 +1）、`state_sha256`（对应控制状态规范 JSON 的 SHA-256）、`recorded_at`、`entry_hash`（对除 `entry_hash` 与签名字段外全部字段的规范 JSON 计算 SHA-256）；配置任一 Ed25519 签名私钥、信任公钥/信任库或吊销列表时，每条锚点追加 `signature_algorithm="ed25519"`、`key_id`、`public_key`、`signature`，复用与 v0.28.0 控制状态相同的签名/轮换/吊销规则，验签失败报 `automatic retention control state anchor invalid: ...`。
- 写入：每次暂停/恢复实际切换状态时，在原子替换控制状态文件成功后以 `flush` + `fsync` + 目录 `fsync` 追加一条锚点，锚点序号必须等于上一锚点序号 + 1；锚点追加失败时回滚截断锚文件并恢复旧状态文件字节，记录同步错误并返回 HTTP 503 / code `1010`，不会留下状态与锚链不一致的已提交状态。
- 读取与失败关闭：读取、启动加载、后台轮询同步、状态读取与暂停/恢复命令均校验整条锚链的版本、序号连续、前向哈希链接、条目哈希、控制序号、状态哈希（如配置签名则逐条验签），并要求最新锚点序号与状态哈希同当前控制状态完全一致。仅替换/回滚控制状态文件报 `automatic retention control state anchor mismatch: state sequence ... != anchor sequence ...` 或 `state hash differs from latest anchor`；锚链截短使状态领先报 anchor mismatch/state hash differs；锚点被篡改报 `entry hash mismatch`；锚文件缺失报 `anchor missing`；控制状态缺失但锚存在报 `state file missing while anchor present`；锚链语法/断链/版本/序号错误报 `automatic retention control state anchor invalid: ...`。失败时暂停/恢复端点返回 HTTP 503 / code `1010` 且不覆盖文件、不改变本地状态，启动加载失败拒绝启动调度，后台同步失败仅记录错误，修复有效且一致的链后自动恢复并更新锚点统计。
- 响应与状态字段：暂停/恢复成功响应在 v0.28.0 的 17 个字段基础上新增 `control_anchor_configured`、`control_anchor_sequence`、`control_anchor_hash`（最近一次已验证锚点序号与最新条目哈希，未配置为 `false`/`0`/`null`），共 20 个字段。`/api/v1/audit/status` 新增 `auto_retention_control_anchor_configured`、`auto_retention_control_anchor_sequence`、`auto_retention_control_anchor_hash`、`auto_retention_control_anchor_entries`（已验证锚链条目数）。
- 指标：`/metrics` 新增 `ecommerce_compliance_audit_auto_retention_control_anchor_configured`（gauge）、`ecommerce_compliance_audit_auto_retention_control_anchor_sequence`（gauge）、`ecommerce_compliance_audit_auto_retention_control_anchor_entries`（gauge）；原共享控制与签名指标保持兼容。
- 边界：本地追加式锚链可检出仅替换/回滚控制状态文件、锚链截短/前缀替换/条目篡改/缺失，以及状态文件与锚链不同步；若攻击者同时把控制状态文件与整份锚链回滚到同一旧前缀，本地文件无法自行发现，需将锚链存放在只追加/只读介质（WORM）或把最新锚点序号/哈希抄送到外部见证/监控。锚链只保护暂停/恢复控制状态，不替代审计链锚点；未配置锚路径时保持 v0.28.0 行为；不改变检测规则、REST/MCP 业务字段、对账锁语义、保留清单与审计链哈希格式。

### 5.75 共享控制状态外部见证检查点与整链回滚检出（v0.30.0）

新增可选环境变量 `AUDIT_RETENTION_AUTO_CONTROL_WITNESS_PATH`（去空格后空值表示关闭，默认保持 v0.29.0 行为；`docker-compose.yml` 与 `docker-compose.prod.yml` 默认 `/witness/audit-auto-control.witness.jsonl`，挂载独立 `audit_witness:/witness` 卷，API/MCP 共享该卷；必须与 `AUDIT_RETENTION_AUTO_CONTROL_PATH` 及 `AUDIT_RETENTION_AUTO_CONTROL_ANCHOR_PATH` 同时配置，否则配置错误并失败关闭）。见证路径不得与控制状态文件、控制锁文件、锚链文件、审计日志、保留清单、审计锚点或锚点历史路径冲突，冲突时初始化抛 `ValueError` 拒绝启动或标记配置错误失败关闭。

- 见证格式与判定：见证文件是与锚链逐条同构的 JSONL 历史（复制锚链每行的 `version`/`history_seq`/`prev_hash`/`sequence`/`state_sha256`/`recorded_at`/`entry_hash` 及可选 Ed25519 签名字段）。读取、启动加载、后台轮询、状态读取与暂停/恢复命令在完成整条锚链校验后，校验见证条目数不超过锚链条目数且逐条与锚链对应条目完全相等：见证超前于锚链（状态与整份锚链一起回滚到旧前缀）报 `automatic retention control state witness invalid: anchor chain (X entries) shorter than witness (Y entries)`；见证字段与锚链不一致报 `automatic retention control state witness mismatch: entry N differs from anchor chain`；锚链存在但见证缺失报 `witness missing`；锚链缺失但见证存在报 `anchor missing while witness present`；见证 JSON/空文件/非对象错误报 `automatic retention control state witness invalid: ...`。失败关闭 HTTP 503 / code `1010`，不覆盖任何文件、不改变本地状态；修复一致后自动恢复。
- 写入与崩溃滞后：每次暂停/恢复在锚链追加成功（`flush` + `fsync` + 目录 `fsync`）后追加见证条目；若此前见证因进程崩溃落后于锚链若干条，则本次按锚链顺序补齐缺失条目再追加新条目。见证追加/目录 fsync 失败时按旧字节恢复见证、截断/删除新锚点并恢复旧控制状态文件，返回 HTTP 503 / code `1010`，不留下三文件不一致。读取时允许见证为锚链的合法前缀（滞后），并将其视为崩溃恢复窗口；下一次成功写入自动补齐。
- 响应与状态字段：暂停/恢复成功响应在 v0.29.0 的 20 个字段基础上新增 `control_witness_configured`、`control_witness_sequence`、`control_witness_hash`、`control_witness_entries`（最近一次已验证见证序号、最新条目哈希与条目数，未配置为 `false`/`0`/`null`/`0`），共 24 个字段。`/api/v1/audit/status` 新增 `auto_retention_control_witness_configured`、`auto_retention_control_witness_sequence`、`auto_retention_control_witness_hash`、`auto_retention_control_witness_entries`。
- 指标：`/metrics` 新增 `ecommerce_compliance_audit_auto_retention_control_witness_configured`（gauge）、`ecommerce_compliance_audit_auto_retention_control_witness_sequence`（gauge）、`ecommerce_compliance_audit_auto_retention_control_witness_entries`（gauge）；原共享控制、签名与锚链指标保持兼容。
- 边界：独立卷/独立路径的外部见证可检出“状态文件 + 整份锚链”被一起回滚到旧前缀（只要见证未被同步回滚）；若攻击者同时拥有见证存储写权限并把状态、锚链与见证三者回滚到同一旧快照，本地文件仍无法自行发现，需要 WORM/只追加介质或外部不可回滚见证。见证默认与 `/data` 分开落在 `audit_witness` 卷，但仍在同一 Docker 主机，生产备份/恢复需把两个卷作为独立信任域管理。锚链/见证只保护暂停/恢复控制状态，不替代审计链锚点；未配置见证路径时保持 v0.29.0 行为；不改变检测规则、REST/MCP 业务字段、对账锁语义、保留清单与审计链哈希格式。

### 5.76 共享控制状态外部见证只读钉住检查点与三文件整链回滚强检出（v0.31.0）

新增可选环境变量 `AUDIT_RETENTION_AUTO_CONTROL_WITNESS_PIN_PATH`（去空格后空值表示关闭，保持 v0.30.0 行为；Compose 默认留空）。钉住路径必须与 `AUDIT_RETENTION_AUTO_CONTROL_PATH`、`AUDIT_RETENTION_AUTO_CONTROL_ANCHOR_PATH` 及 `AUDIT_RETENTION_AUTO_CONTROL_WITNESS_PATH` 同时配置，否则配置错误并失败关闭；不得与控制状态文件、控制锁文件、锚链文件、见证文件、审计日志、保留清单、审计锚点或锚点历史路径冲突（与控制状态路径冲突初始化抛 `ValueError`，其余冲突标记配置错误并失败关闭）。

- 钉住文件格式与导出：只读 JSON，包含 `version=1`、`history_seq`（见证/锚链历史条目序号，>=1）、`sequence`（对应控制状态序号，>=1）、`entry_hash`（该条锚点 64 位十六进制哈希）与 `pinned_at`（非空 UTC 时间字符串）。可用 `python scripts/export_control_witness_pin.py --witness <见证JSONL> --out <钉住JSON>` 从本地一致的见证文件预检链结构、重算条目哈希并原子导出；脚本仅做本地预检，不替代服务端完整锚链验签/见证校验。服务对钉住文件只读不写，生产应将其放在服务账号无写权限的独立挂载/受保护目录。
- 校验与失败关闭：读取、启动加载、后台轮询同步、状态读取与暂停/恢复命令在完成整条锚链校验与见证逐条校验后，继续校验钉住检查点：锚链历史短于钉住条目（状态、整份锚链与见证一起回滚到低于钉住检查点的旧前缀）报 `automatic retention control state witness pin invalid: anchor chain (X entries) shorter than pinned checkpoint (N entries)`；第 `history_seq` 条的 `sequence` 或 `entry_hash` 与钉住文件不符报 `pinned checkpoint mismatch at entry N`；钉住文件缺失报 `pin missing`；JSON/版本/字段类型错误报 `malformed JSON`/`not a JSON object`/`unsupported version`/`malformed history_seq`/`malformed sequence`/`malformed entry_hash`/`malformed pinned_at`；锚链与见证缺失但钉住存在报 `anchor chain missing while pin present`。以上失败均失败关闭（控制命令 HTTP 503 / code `1010` 且不覆盖任何文件、不改变本地状态，启动加载失败拒绝启动调度，后台同步仅记错误并保留上次已验证统计），修复一致后自动恢复。
- 响应与状态字段：暂停/恢复成功响应在 v0.30.0 的 24 个字段基础上新增 `control_witness_pin_configured`、`control_witness_pin_sequence`、`control_witness_pin_hash`、`control_witness_pin_entries`（最近一次已验证钉住检查点的控制序号、条目哈希与历史条目数，未配置为 `false`/`0`/`null`/`0`），共 28 个字段。`/api/v1/audit/status` 新增 `auto_retention_control_witness_pin_configured`、`auto_retention_control_witness_pin_sequence`、`auto_retention_control_witness_pin_hash`、`auto_retention_control_witness_pin_entries`。
- 指标：`/metrics` 新增 `ecommerce_compliance_audit_auto_retention_control_witness_pin_configured`（gauge）、`ecommerce_compliance_audit_auto_retention_control_witness_pin_sequence`（gauge）、`ecommerce_compliance_audit_auto_retention_control_witness_pin_entries`（gauge）；原共享控制、签名、锚链与见证指标保持兼容。
- 边界：钉住检查点是历史“下限”而非自动前进的最新头，可检出状态/锚链/见证三文件同步回滚到低于钉住条目的旧前缀；控制状态继续前进时钉住条目仍保持有效，直到外部重新导出并替换钉住文件（未推进前回滚到不低于钉住条目的旧前缀仍会被接受）。钉住文件本身若被一起回滚/替换则无法自行检出，仍需只读挂载/独立受保护存储/WORM 或外部监控；未配置钉住路径时保持 v0.30.0 行为；不改变检测规则、REST/MCP 业务字段、对账锁语义、保留清单与审计链哈希格式。

### 5.77 外部见证钉住检查点单调推进工具与滞后观测（v0.32.0）

新增运维脚本 `scripts/advance_control_witness_pin.py`，用于更新已存在的只读钉住 JSON（首次创建或低层导出仍可用 `scripts/export_control_witness_pin.py`）：

- 用法：`python scripts/advance_control_witness_pin.py --witness <见证JSONL> --pin <钉住JSON> [--history-seq N] [--min-history-seq N] [--allow-create] [--lock-timeout 30]`。默认目标为见证当前末条；`--history-seq N` 选取见证第 N 条（必须 `1 <= N <= 见证条目数`）；`--min-history-seq N` 要求目标不低于 N。钉住文件不存在时必须显式传 `--allow-create`；`--lock-timeout` 为非负有限秒数。
- 一致性校验：先按 v0.31.0 规则校验见证 JSONL（序号连续、前一哈希链、条目哈希）；若 `--pin` 已存在，校验其 `version`/`history_seq`/`sequence`/`entry_hash`/`pinned_at` 结构，并核对其 `sequence` 与 `entry_hash` 与见证第 `history_seq` 条一致。拒绝把 `history_seq` 回退到更早条目（`refusing to regress pin: existing history_seq X > target Y`）、拒绝同序号不同条目或旧钉住与见证不符（`existing pin does not match witness at entry N`）、拒绝覆盖损坏的既有钉住文件。
- 幂等与原子替换：目标检查点与现有检查点完全一致时直接返回现有 JSON、不改写文件字节；需要推进时保留现有文件权限（新建默认 `0644`），经同目录 `<pin>.lock` 锁文件串行、临时文件 + `fsync` + `os.replace` + 目录 `fsync` 原子替换，拒绝替换符号链接钉住路径；成功时 stdout 输出紧凑钉住 JSON 并返回 0，错误时向 stderr 输出 `advance control witness pin failed: ...` 并返回 1。脚本由外部运维运行，不替代服务端锚链验签/见证校验。
- 滞后观测：服务在钉住检查点校验通过后按 `pin_lag_entries = max(0, anchor_entries - pin_entries)` 计算当前锚链条目数相对已钉住历史条目的滞后数（未配置钉住或尚无已验证钉住时为 0）；该值是诊断观测，不会使控制命令或健康检查失败关闭。暂停/恢复成功响应新增 `control_witness_pin_lag_entries`（第 29 个字段），`/api/v1/audit/status` 新增 `auto_retention_control_witness_pin_lag_entries`，`/metrics` 新增 `ecommerce_compliance_audit_auto_retention_control_witness_pin_lag_entries`。钉住文件仍位于 4 元组源指纹中，外部原子推进钉住文件后下一次状态读取/轮询同步会重新校验并更新钉住统计与滞后值（热更新）。
- 边界：只提供单一钉住文件，不做自动推进；外部运维仍须在批准的控制变更后运行推进脚本并发布到只读挂载；若连同钉住文件一起回滚到旧检查点，仍需 WORM/独立受保护存储或外部监控；滞后数值不替代外部监控告警阈值配置，也不改变 v0.31.0 的失败关闭语义、检测规则、REST/MCP 业务字段、保留清单与审计链格式。

## 6. 错误码约定

| code | HTTP | 说明 |
|---|---|---|
| 0 | 200 | 检测成功 |
| 1001 | 200 | 文本为空、超长，或批量参数不合法 |
| 1002 | 200 | 请求参数格式错误，或 `industry`/`platform` 取值不支持 |
| 1003 | 429 | 触发限流（响应头带 `Retry-After`） |
| 1004 | 401 | 未通过 `X-API-Key` 校验（仅启用鉴权时） |
| 1005 | 403 | 无权限访问目标租户审计数据或 `/metrics`（仅 admin） |
| 1006 | 503 | `AUDIT_FAIL_CLOSED=1` 时审计写入/锚点更新失败或审计未正确配置，拒绝返回检测成功结果 |
| 1007 | 413 | 请求体超过 `MAX_REQUEST_BYTES` 上限（HTTP 层直接拒绝） |
| 1008 | 503 | 限流存储不可用（SQLite 数据库异常或关闭），拒绝请求 |
| 1009 | 503 | API Key 存储不可用（`API_KEYS_FILE` 缺失、不可读、文件变更中或校验失败），认证失败关闭 |
| 1010 | 503 | 运行时审计保留对账失败（`AuditRetentionError`：保留清单无效、配置非法、审计未启用或对账执行失败）或共享暂停控制状态损坏/缺失/回滚/写失败/签名无效/锚链缺失/不一致/篡改/见证缺失/篡改/超前/钉住检查点缺失/篡改/超前（v0.27.0–v0.31.0）；手动对账失败时 `/healthz` 降级、`/readyz` 503，下一次成功对账恢复 |
| 1011 | 409 | 自动对账调度暂停/恢复冲突：自动调度未启用（间隔为 0、未配置审计路径或审计未启用）或调度线程未运行；不改变状态与健康检查 |
| 5000 | 500 | 服务内部错误 |

业务错误统一返回 HTTP 200，调用方以 `code` 为准；鉴权、越权、限流、失败关闭、请求体超限与调度控制冲突拦截使用 401 / 403 / 429 / 503 / 413 / 409。

错误响应统一结构：

```json
{
  "code": 1001,
  "msg": "text is empty",
  "data": null
}
```

## 7. 版本与兼容

- 契约版本随服务能力升级；规则版本单独由 `rules/ecommerce_rules.json` 的 `rule_version` 标识（当前 `v1.7`）。
- `v0.32.0` 外部见证钉住检查点单调推进工具与滞后观测：新增 `scripts/advance_control_witness_pin.py`，支持 `--history-seq`/`--min-history-seq`/`--allow-create`/`--lock-timeout`，校验见证链与既有钉住结构及其见证前缀一致性，拒绝 `history_seq` 回退、同序号错配、损坏既有钉住与符号链接路径，同目标幂等不改写字节，原子替换并保留权限；服务新增 `control_witness_pin_lag_entries`（暂停/恢复响应共 29 字段）、`auto_retention_control_witness_pin_lag_entries` 状态字段与 `ecommerce_compliance_audit_auto_retention_control_witness_pin_lag_entries` 指标（钉住文件变化下次状态/轮询热更新）；未配置钉住时保持 v0.30.0 行为，检测规则、业务字段、调度、保留清单与审计链格式不变。
- `v0.31.0` 共享控制状态外部见证只读钉住检查点与三文件整链回滚强检出：新增可选 `AUDIT_RETENTION_AUTO_CONTROL_WITNESS_PIN_PATH`（Compose 默认留空，必须与控制状态路径、锚链路径和见证路径同配，Compose/示例默认保持关闭），钉住文件为 `scripts/export_control_witness_pin.py` 导出的只读 JSON（`version`/`history_seq`/`sequence`/`entry_hash`/`pinned_at`）；读取/启动/同步/控制命令在锚链与见证校验后校验钉住历史条目的序号与哈希，状态、锚链与见证一起回滚到低于钉住检查点的旧前缀报 `shorter than pinned checkpoint`，钉住条目不符/缺失/语法错误/锚链缺失失败关闭（HTTP 503 / code `1010`，启动拒绝调度），失败不覆盖文件；暂停/恢复响应新增 `control_witness_pin_configured`/`control_witness_pin_sequence`/`control_witness_pin_hash`/`control_witness_pin_entries`（共 28 字段），状态新增 4 个 `auto_retention_control_witness_pin_*` 字段，指标新增 3 个 `ecommerce_compliance_audit_auto_retention_control_witness_pin_*` gauge；钉住检查点需外部推进且需只读受保护挂载，回滚钉住文件本身仍需 WORM/外部监控；未配置钉住路径时保持 v0.30.0 行为，检测规则、REST/MCP 业务字段、调度、保留清单与审计链格式不变。
- `v0.30.0` 共享控制状态外部见证检查点与整链回滚检出：新增可选 `AUDIT_RETENTION_AUTO_CONTROL_WITNESS_PATH`（Compose 默认 `/witness/audit-auto-control.witness.jsonl`，挂载独立 `audit_witness` 卷，必须与控制状态路径和锚链路径同配），见证文件保存与锚链逐条一致的 JSONL 前缀；每次暂停/恢复在锚链追加成功后追加见证，见证可因崩溃滞后并在下次写入自动补齐；读取/启动/同步/控制命令校验见证逐条匹配锚链，检出状态与整份锚链一起回滚到旧前缀（`shorter than witness`）、见证字段篡改（`witness mismatch`）、见证缺失（`witness missing`）、见证存在而锚缺失（`anchor missing while witness present`）并失败关闭（HTTP 503 / code `1010`，启动拒绝调度），见证写失败回滚见证/锚链/控制状态三文件；暂停/恢复响应新增 `control_witness_configured`/`control_witness_sequence`/`control_witness_hash`/`control_witness_entries`（共 24 字段），状态新增 4 个 `auto_retention_control_witness_*` 字段，指标新增 3 个 `ecommerce_compliance_audit_auto_retention_control_witness_*` gauge；未配置见证路径时保持 v0.29.0 行为，检测规则、REST/MCP 业务字段、调度、保留清单与审计链格式不变。
- `v0.29.0` 共享控制状态追加式单调锚链与回滚检出：新增可选 `AUDIT_RETENTION_AUTO_CONTROL_ANCHOR_PATH`（Compose 默认 `/data/audit-auto-control.anchor.jsonl`，必须与 `AUDIT_RETENTION_AUTO_CONTROL_PATH` 同配），每次暂停/恢复写状态后追加一条 JSONL 锚点，绑定控制序号、状态规范 JSON SHA-256、前一锚点哈希并在配置 Ed25519 时逐条签名；读取/启动/同步/控制命令校验整条锚链与最新锚点一致性，检出仅替换/回滚状态文件、锚链截短/替换/篡改/缺失并失败关闭（HTTP 503 / code `1010`，启动拒绝调度，写锚失败回滚状态与锚文件）；暂停/恢复响应新增 `control_anchor_configured`/`control_anchor_sequence`/`control_anchor_hash`（共 20 字段），状态新增 `auto_retention_control_anchor_configured`/`auto_retention_control_anchor_sequence`/`auto_retention_control_anchor_hash`/`auto_retention_control_anchor_entries`，指标新增 `ecommerce_compliance_audit_auto_retention_control_anchor_configured`/`_sequence`/`_entries`；本地锚链不能发现状态与整份锚链被一起回滚到同一旧前缀，需 WORM/外部见证补充；未配置锚路径时保持 v0.28.0 行为，检测规则、REST/MCP 业务字段、调度、保留清单与审计链格式不变。
- `v0.28.0` 共享控制状态 Ed25519 签名与密钥轮换/吊销：配置 Ed25519 审计签名、信任公钥或吊销列表时，`AUDIT_RETENTION_AUTO_CONTROL_PATH` 状态文件必须携带 `signature_algorithm=ed25519`/`key_id`/`public_key`/`signature`，写入前按当前密钥签名，读取/启动/同步/控制命令均验签并覆盖字段篡改、缺签名、未知签名者、公钥不符与已吊销密钥失败关闭（控制命令 HTTP 503 / code `1010`，启动拒绝调度）；支持当前密钥与轮换信任公钥验证、只读验证进程加载但无写私钥时拒写；暂停/恢复响应新增 `control_signature_required`/`control_signed`/`control_signature_key_id`（共 17 字段），状态新增 `auto_retention_control_signature_required`/`auto_retention_control_signed`/`auto_retention_control_signature_key_id`，指标新增 `ecommerce_compliance_audit_auto_retention_control_signature_required` 与 `ecommerce_compliance_audit_auto_retention_control_signed`；未配置 Ed25519 时保持 v0.27.0 行为，检测规则、REST/MCP 业务字段、调度抖动/退避、运行历史、看门狗、锁超时预算、签名保留清单与审计链格式保持不变。
- `v0.27.0` 自动对账控制状态持久化与跨进程同步：新增可选 `AUDIT_RETENTION_AUTO_CONTROL_PATH`（默认关闭，Compose 默认 `/data/audit-auto-control.json`），状态文件带 `version`/`sequence`/`paused`/`paused_at`/`last_resumed_at`/`updated_at`，原子写 + fsync + 目录 fsync，同目录 `.lock` 跨进程串行；多进程共享暂停/恢复、重启恢复持久化暂停态、约 `0.25s` 轮询同步；损坏/非法/缺失/回滚/写失败控制命令返回 HTTP 503 / code `1010`（启动加载失败拒绝启动调度），记录同步错误并保持本地状态；暂停/恢复响应新增 `control_shared`/`control_sequence`（共 14 字段），状态新增 `auto_retention_control_shared`/`auto_retention_control_sequence`/`auto_retention_control_sync_errors`/`auto_retention_control_last_sync_error`，指标新增 `control_shared`/`control_sequence`/`control_sync_errors_total`；未配置时保持 v0.26.0 行为，检测规则、REST/MCP 业务字段、调度抖动/退避、运行历史、看门狗、锁超时预算、签名保留清单与审计链格式保持不变。
- `v0.26.0` 自动对账调度运行时暂停/恢复控制：新增管理端 `POST /api/v1/audit/retention/auto/pause` 与 `POST /api/v1/audit/retention/auto/resume`（仅 `admin`，不写审计、不占限流配额），暂停清空下一周期截止时间并保留调度线程，看门狗不误报 `overdue`/降级；恢复按当前退避与抖动重新计算下一周期并唤醒等待；新增 `auto_retention_paused`、`auto_retention_paused_at`、`auto_retention_last_resumed_at`、`auto_retention_pauses`、`auto_retention_resumes` 状态字段与 `ecommerce_compliance_audit_auto_retention_paused`、`pauses_total`、`resumes_total` 指标；未启用或未运行时返回 HTTP 409 / code `1011`；检测规则、REST/MCP 业务字段、调度抖动/退避、运行历史、看门狗、锁超时预算、签名保留清单与审计链格式保持不变。
- `v0.25.0` 自动对账调度运行历史与失败恢复观测：新增 `AUDIT_RETENTION_AUTO_HISTORY_SIZE`（非负整数，默认 `20`，最大 `200`，`0` 关闭），进程内保留最近 N 次自动对账记录（新到旧，含结果/耗时/变更/裁剪/锁等待/连续失败/错误），新增 `auto_retention_recoveries`、`auto_retention_last_failure_at`、`auto_retention_last_failure_error` 以及 `/metrics` 的 `history_size`、`history_entries`、`recoveries_total`；检测规则、REST/MCP 业务字段、调度抖动/退避、看门狗、锁超时预算、签名保留清单与审计链格式保持不变。
- `v0.24.0` 自动对账调度随机抖动与连续失败指数退避：新增 `AUDIT_RETENTION_AUTO_JITTER_SECONDS` 与 `AUDIT_RETENTION_AUTO_BACKOFF_MAX_SECONDS`（均为非负整数秒，默认/空值/非法值=`0` 关闭），每次调度等待叠加 `random.uniform(0, jitter)`，连续失败第 `n` 次按 `min(interval * 2^n, max(interval, backoff_max))` 计算退避且成功后恢复基础间隔；看门狗截止时间使用实际等待（含抖动/退避）；`/api/v1/audit/status` 新增 `auto_retention_jitter_seconds`、`auto_retention_backoff_max_seconds`、`auto_retention_next_delay_seconds`、`auto_retention_last_jitter_seconds`、`auto_retention_backoff_active`，`/metrics` 新增对应 5 个 gauge；检测规则、REST/MCP 业务字段、锁超时语义、签名保留清单格式与审计链哈希格式保持不变。
- `v0.23.0` 自动对账全路径统一锁超时预算与分阶段锁等待观测：`AUDIT_RETENTION_AUTO_LOCK_TIMEOUT_SECONDS` 升级为自动对账锁等待总预算，进程内 `_crypto_lock`、进程内审计实例锁与跨进程 `.lock` 文件锁共用同一截止时间，后一阶段仅使用剩余预算；任一阶段超时抛 `AuditLockTimeoutError` 并计入自动对账失败、`auto_retention_lock_timeouts` 递增，`/healthz` 降级、`/readyz` 503，下一周期成功自动恢复，`timeout=0` 三阶段均保持阻塞等待；`/api/v1/audit/status` 新增 `auto_retention_last_crypto_lock_wait_seconds`、`auto_retention_last_instance_lock_wait_seconds`、`auto_retention_last_file_lock_wait_seconds`，`/metrics` 新增对应 3 个 gauge；检测规则、REST/MCP 业务字段、签名保留清单格式与审计链哈希格式保持不变。
- `v0.22.0` 自动对账有界锁等待与锁竞争观测：新增 `AUDIT_RETENTION_AUTO_LOCK_TIMEOUT_SECONDS`（非负整数秒，默认 `30`，`0` 禁用超时），仅自动对账路径以非阻塞轮询等待跨进程审计文件锁，超时抛 `AuditLockTimeoutError`（`AuditRetentionError` 子类）并计入自动对账失败、`auto_retention_lock_timeouts` 递增，`/healthz` 降级、`/readyz` 503，下一周期成功对账自动恢复；`/api/v1/audit/status` 新增 `auto_retention_lock_timeout_seconds`、`auto_retention_lock_timeouts`、`auto_retention_last_lock_wait_seconds`，`/metrics` 新增 `ecommerce_compliance_audit_auto_retention_lock_timeout_seconds`、`ecommerce_compliance_audit_auto_retention_lock_timeouts_total`、`ecommerce_compliance_audit_auto_retention_last_lock_wait_seconds`；手动对账、启动收敛、审计写入等路径保持阻塞锁语义；检测规则、REST/MCP 业务字段、签名保留清单格式与审计链哈希格式保持不变。
- `v0.21.0` 审计保留自动调度健康看门狗与运行时观测：新增 `AUDIT_RETENTION_AUTO_OVERDUE_GRACE_SECONDS`（非负整数秒，默认 `300`），自动调度线程记录 `scheduler_started_at`/`last_started_at`/`last_duration_seconds`/`next_run_at`，并在预期运行但线程停止或超过截止时间 + 宽限期仍未完成周期时置 `auto_retention_scheduler_degraded=true`，`/healthz` 降级、`/readyz` 503，恢复后自动恢复；`/api/v1/audit/status` 新增 8 个状态字段，`/metrics` 新增 4 个指标；检测规则、REST/MCP 业务字段、签名保留清单格式与审计链哈希格式保持不变。
- `v0.20.0` 审计保留周期自动对账：新增 `AUDIT_RETENTION_AUTO_INTERVAL_SECONDS`（非负整数秒，默认 `0` 关闭），API 与 MCP 启动后台守护线程按周期调用 `AuditLog.auto_reconcile_retention()`，复用跨进程文件锁与签名清单/裁剪逻辑，无变更时幂等且不触碰 `manual_retention_*` 统计；失败记录 `auto_retention_error` 并累加连续失败计数、使 `/healthz` 降级与 `/readyz` 503，下一周期成功自动恢复；`/api/v1/audit/status` 新增 `auto_retention_*` 字段，`/metrics` 新增 10 个 `ecommerce_compliance_audit_auto_retention_*` 指标；检测规则、REST/MCP 业务字段与审计链哈希格式保持不变。
- `v0.19.0` 运行时审计保留对账：新增 `AuditLog.reconcile_retention()` 与管理端 `POST /api/v1/audit/retention/reconcile`（仅 `admin`，不写审计、不占限流配额），按当前配置立即写入/升级签名保留清单并裁剪超限归档段与未登记残留孤儿段，返回前后保留计划及 `changed`/`manifest_updated`/`pruned_segments`/`pruned_bytes`/`pruned_segment_names`；无变更时幂等且清单字节与 mtime 不变；保留清单无效/配置非法/审计未启用/对账失败返回 HTTP 503 / code `1010` 并记录 `manual_retention_error`（`/healthz` 降级、`/readyz` 503，下一次成功对账恢复）；`/api/v1/audit/status` 新增 `manual_retention_*` 字段，`/metrics` 新增 4 个 `ecommerce_compliance_audit_manual_retention_*` 指标；检测规则、REST/MCP 业务字段与审计链哈希格式保持不变。
- `v0.18.0` 审计归档保留段数策略签名绑定与只读保留计划预览：签名保留清单新增 `policy_segments`（非负整数，随清单签名），旧 v0.15/v0.16/v0.17 清单缺少该字段时保持兼容并在下一次轮转/对账/启动自动升级写入，非法值报 `retention manifest segment fields malformed` 并失败关闭；新增只读 `retention_plan()` 与管理端 `GET /api/v1/audit/retention/plan`（支持 `segments`/`max_bytes`/`max_age_seconds` 候选策略预览，不写清单/不删段/不改计数），返回保留/待清理段、字节数、基线 seq、清单是否需更新及变更字段列表；`verify`、证据包导出与 `verify_audit_bundle.py` 离线校验交叉核对 `policy_segments` 与 `manifest_policy_segments`；检测规则、REST/MCP 业务字段与审计链哈希格式保持不变。
- `v0.17.0` 审计归档保留年龄上限与启动期即时收敛：新增 `AUDIT_RETENTION_MAX_AGE_SECONDS`（非负整数秒，默认 `0` 关闭；`>0` 时要求 `AUDIT_MAX_BYTES>0`，否则 `retention_error` 并在 `APP_ENV=production` 拒绝启动）。轮转、对账或启动时在 `AUDIT_RETENTION_SEGMENTS` 段数上限与 `AUDIT_RETENTION_MAX_BYTES` 字节预算裁剪后，按归档段 mtime 从最旧段裁剪超过年龄上限的段，始终保留最新 1 个归档段；最新归档段仍超过年龄上限时保留并在状态标记 `retention_over_age=true`。签名保留清单新增 `policy_max_age_seconds`（非负整数，随清单签名）；旧 v0.15/v0.16 清单缺少该字段时保持兼容，并在下一次轮转/对账/启动自动升级写入；该字段格式非法报 `retention manifest age fields malformed` 并失败关闭。API 与 MCP 在启动预检与存储空间检查后调用 `run_startup_retention()` 即时收敛当前保留策略：按当前段数、字节预算与年龄上限裁剪旧归档段并更新签名清单；启动期对账/裁剪失败抛出 `AuditRetentionError` 拒绝启动。启动统计写入 `startup_retention_checked`/`startup_retention_checked_at`/`startup_retention_pruned_segments`/`startup_retention_pruned_bytes`/`startup_retention_manifest_updated`/`startup_retention_error`；`/api/v1/audit/status` 新增 `retention_max_age_seconds`/`retention_over_age` 与上述 `startup_retention_*` 字段，`/metrics` 新增 `ecommerce_compliance_audit_retention_max_age_seconds`、`ecommerce_compliance_audit_retention_over_age`、`ecommerce_compliance_audit_startup_retention_checked`、`ecommerce_compliance_audit_startup_retention_pruned_segments`、`ecommerce_compliance_audit_startup_retention_pruned_bytes`、`ecommerce_compliance_audit_startup_retention_manifest_updated`；API 启动日志记录 `audit_retention_max_age_seconds`。`verify`、`summary`、`query`、证据包导出与 `verify_audit_bundle.py` 离线全量/流式校验兼容 `policy_max_age_seconds` 并交叉校验 manifest 与 `retention_manifest` 证据。检测规则、REST/MCP 业务字段与审计链哈希格式保持不变。
- `v0.16.0` 审计归档保留字节预算与清单字节绑定：新增 `AUDIT_RETENTION_MAX_BYTES`（非负整数，默认 `0` 关闭；要求 `AUDIT_MAX_BYTES>0` 且预算 `>=` `AUDIT_MAX_BYTES`，否则 `retention_error` 并在 `APP_ENV=production` 拒绝启动）。轮转或对账时先按 `AUDIT_RETENTION_SEGMENTS` 段数上限裁剪，再按总字节预算从最旧归档段裁剪，仅保留最新且总字节不超过预算的连续归档段（至少保留最新 1 个归档段；最新单段超过预算时保留并在状态标记 `retention_over_budget=true`）。签名保留清单新增 `policy_max_bytes` 与 `retained_bytes`（活动归档段总字节数，随清单签名）；校验时核对活动归档段实际字节数，不一致报 `retention active segments size mismatch` 并失败关闭；旧 v0.15 清单无新字段时保持兼容，下一次轮转/对账自动升级写入。`verify`、`summary`、`query`、证据包导出与 `verify_audit_bundle.py` 离线全量/流式校验兼容新字段并交叉校验；`/api/v1/audit/status` 新增 `retention_max_bytes`/`retention_retained_bytes`/`retention_over_budget`/`retention_pruned_bytes`，`/metrics` 新增 `ecommerce_compliance_audit_retention_max_bytes`、`ecommerce_compliance_audit_retention_retained_bytes`、`ecommerce_compliance_audit_retention_over_budget`、`ecommerce_compliance_audit_retention_pruned_bytes_total`；API 启动日志记录 `audit_retention_max_bytes`。检测规则、REST/MCP 业务字段与审计链哈希格式保持不变。
- `v0.15.0` 审计归档保留策略与签名保留清单（v0.15.0）：新增 `AUDIT_RETENTION_SEGMENTS`（非负整数，默认 `0` 关闭；设为 `N>0` 时轮转后仅保留最新 `N` 个归档段，不含当前活动文件）。发生裁剪或首次启用保留策略时，先原子写入侧车签名保留清单 `<审计日志路径>.retention.json`（`version`、`algorithm`、`retained_from_seq`、`retained_from_prev_hash`、`active_segments`、`updated_at` 及与锚点一致的 HMAC/Ed25519 签名字段；临时文件 + `fsync` + `os.replace` + 目录 `fsync`），再删除被裁剪的最旧归档段并 `fsync` 审计父目录；清单写入/裁剪失败或残留崩溃段时下一次写入自动对账收敛或失败关闭，被篡改的清单、缺失活动段与保留基线不一致均拒绝校验/写入。`verify`、`summary`、`query`、证据包导出与 `verify_audit_bundle.py` 离线全量/流式校验均改为按清单 `active_segments` 与 `retained_from_seq`/`retained_from_prev_hash` 基线校验；保留清单自身签名同时进入证据包 `anchor_evidence` 交叉验证（缺清单/字段不一致/验签失败/已吊销密钥均拒绝）。`/api/v1/audit/status` 新增 `retention_segments`/`retention_enabled`/`retention_manifest_configured`/`retention_manifest_exists`/`retention_pruned_segments`/`retention_error`，`/metrics` 新增 `ecommerce_compliance_audit_retention_segments` 与 `ecommerce_compliance_audit_retention_pruned_segments_total`；API 启动日志记录 `audit_retention_segments`/`audit_retention_manifest`；保留清单路径不得与 `AUDIT_ANCHOR_PATH` 或 `AUDIT_ANCHOR_HISTORY_PATH` 冲突（冲突及 `retention_error` 在 `APP_ENV=production` 启动校验中拒绝启动）。裁剪后审计链合法起点为清单基线（`first_seq` 可能大于 1）；裁剪前已导出的旧检查点因 `first_seq`/`checked_lines` 变化需重新采集，未提供保留清单的旧证据包/旧日志保持原校验行为。
- `v0.14.0` 审计目录项落盘耐久保护：`AUDIT_FSYNC=1` 时 POSIX 平台对审计父目录（追加与轮转后）、锚点父目录（`os.replace` 后）、锚点历史父目录（追加后）执行 `fsync`，Windows 开发环境跳过；审计追加目录 `fsync` 失败回滚本次追加并计入 `write_failures`，锚点/锚点历史目录 `fsync` 失败计入 `anchor_failures`，`AUDIT_FAIL_CLOSED=1` 时 REST 503 / code `1006`、MCP 报 `audit unavailable`，`/healthz` 降级、`/readyz` 返回 503，恢复后自动恢复；`/api/v1/audit/status` 新增 `dir_fsync_enabled`，`/metrics` 新增 `ecommerce_compliance_audit_dir_fsync_enabled`，启动日志记录 `audit_dir_fsync`；不新增环境变量，检测规则、REST/MCP 业务字段与审计链格式保持不变。
- `v0.13.0` 审计写入落盘耐久保护：新增 `AUDIT_FSYNC`（默认 `1` 开启，生产必须为 `1`）；每条审计记录写入后执行 `flush` + `fsync` 成功才更新锚点，`fsync` 失败时回滚本次追加（不更新锚点、不消耗序号）、计入 `write_failures`/`consecutive_failures`，`AUDIT_FAIL_CLOSED=1` 时 REST 返回 503 / code `1006`、MCP 报 `audit unavailable`，`/healthz` 降级、`/readyz` 返回 503，恢复后自动恢复健康；`/api/v1/audit/status` 新增 `fsync_enabled`，`/metrics` 新增 `ecommerce_compliance_audit_fsync_enabled`，启动日志记录 `audit_fsync`/`fsync_enabled`；检测规则、REST/MCP 业务字段与审计链格式保持不变。
- `v0.12.0` 审计存储空间保护：新增 `AUDIT_MIN_FREE_BYTES`（默认 `67108864` 字节即 64 MiB，`0` 关闭，生产必须大于 `0`）；API/MCP 启动时在审计链预检后校验审计目录剩余空间，低于阈值或无法读取时抛 `AuditStorageSpaceError` 拒绝启动；运行期每次写入前校验 `剩余空间 >= 阈值 + 本条记录字节数`，不足时不轮转、不写半行、不更新锚点并记入失败计数，`AUDIT_FAIL_CLOSED=1` 时 REST 返回 503 / code `1006`、MCP 报 `audit unavailable`，`/healthz` 降级、`/readyz` 返回 503，空间恢复后下次成功写入自动恢复健康；`/api/v1/audit/status` 新增 `min_free_bytes`/`disk_free_bytes`/`disk_low`/`startup_disk_checked`/`startup_disk_free_bytes`/`startup_disk_low`，`/metrics` 新增 `ecommerce_compliance_audit_disk_free_bytes`、`ecommerce_compliance_audit_disk_min_free_bytes`、`ecommerce_compliance_audit_disk_low`；检测规则、REST/MCP 业务字段与审计链格式保持不变。
- `v0.11.0` 启动期审计链完整性预检：新增 `AUDIT_VERIFY_ON_START`（默认 `1`，生产必须为 `1`），API/MCP 启动前全量校验哈希链、归档段连续性、锚点与锚点历史；失败抛出 `AuditStartupVerificationError` 拒绝启动，防止在损坏或被篡改的审计历史上继续追加。`/api/v1/audit/status` 新增 `startup_verify_*` 快照字段，`/metrics` 新增 `ecommerce_compliance_audit_startup_verify_enabled` 与 `ecommerce_compliance_audit_startup_verify_valid`；检测规则、REST/MCP 业务字段与审计链格式保持不变。
- `v0.10.0` 同租户多密钥重叠轮换与密钥过期：`API_KEYS` / `API_KEYS_FILE` 允许同一 `tenant` 多条 key（`role` 与 `rate_limit` 必须一致，共享租户限流桶，审计按 `key_id` 区分），新增可选 `expires_at`（严格 UTC ISO-8601，到期后该 key 返回 401 / code `1004`，无需修改文件即可自动失效）；`/healthz` 的 `auth` 概要新增 `active`/`expired` 计数，全部 key 过期时 `healthy=false`、`/healthz` 降级、`/readyz` 返回 503 `checks.auth=failed`；`/metrics` 新增 `ecommerce_compliance_auth_active_keys` 与 `ecommerce_compliance_auth_expired_keys`；生产启动校验拒绝无未过期 key 的配置。检测规则、REST/MCP 业务字段与审计链格式保持不变。
- `v0.9.0` API Key 文件热重载与零停机轮换：新增 `API_KEYS_FILE`（格式同 `API_KEYS` 的非空 JSON 数组，完全替代 `API_KEY` / `API_KEYS`），按文件 stat 指纹检测原子替换并热加载，API 与 MCP 无需重启即可轮换/撤销密钥；文件缺失、不可读、非法 JSON、校验失败或数组为空时失败关闭，REST 返回 HTTP 503 / code `1009`（MCP 工具层 `auth store unavailable`，MCP HTTP 返回 503 / JSON-RPC `-32010`）；`/healthz` 增加 `auth` 概要（`source`/`healthy`/`keys`/`generation`/`reloads`/`reload_errors`/`last_error`），`/readyz` 的 `checks` 增加 `auth`，`/metrics` 新增 `ecommerce_compliance_auth_*` 指标；生产配置校验增加 API Key 存储健康检查。检测规则、REST/MCP 业务字段与审计链格式保持不变。
- `v0.8.0` 共享持久限流与限流可观测性：新增可选 SQLite 滑动窗口后端（`RATE_LIMIT_BACKEND=sqlite`、`RATE_LIMIT_DB_PATH`、`RATE_LIMIT_BUSY_TIMEOUT_MS`），支持 API/MCP 跨进程与重启共享配额；SQLite 不可用时失败关闭返回 503 / code `1008` 并记审计（MCP 报 `rate limit unavailable`）；API/MCP `/healthz` 与 `/readyz` 增加 `rate_limit` 健康检查，生产启动校验拒绝不健康存储；`/metrics` 新增限流后端信息、健康、拒绝计数与存储错误计数四项指标。检测规则、REST/MCP 业务字段与审计链格式保持不变。
- `v0.7.0` 生产观测与入口加固：`/metrics` 新增 `ecommerce_compliance_http_responses_total{status}` 按状态码 HTTP 响应计数；MCP HTTP 传输新增无鉴权 `/healthz`、`/readyz` 探针（返回规则与审计检查结果，未就绪返回 503），MCP 容器健康检查改走 `/readyz`；API/MCP Uvicorn 关闭默认 `Server` 头，API 关闭重复访问日志，限制并发 200、keep-alive 5s 与优雅关闭 30s（MCP 支持 `SERVER_LIMIT_CONCURRENCY`/`SERVER_KEEPALIVE_TIMEOUT`/`SERVER_GRACEFUL_SHUTDOWN_TIMEOUT` 覆盖）；Caddy 入口增加 2MB 请求体上限、读头 10s/空闲 2m 与后端连接超时；新增 GitHub Actions CI 与版本一致性测试。检测规则、REST/MCP 业务字段与审计链格式保持不变。
- `v0.6.0` 生产运行层硬化：新增 `RuntimeMiddleware`（请求 ID 注入与响应头、1MiB 可配置请求体上限 413/1007、安全响应头、API 响应 `Cache-Control: no-store`、结构化 JSON 访问日志、请求延迟直方图与 in-flight 指标）；新增 `/readyz` 就绪探针（审计退化返回 503）；`APP_ENV=production/prod` 启动期强校验生产必需配置；MCP `/mcp` HTTP 传输层统一校验 `X-API-Key`，覆盖握手前请求；`Dockerfile` 健康检查改走 `/readyz`；新增 `scripts/load_test.py` 与 `scripts/prod_smoke.py` 生产验收脚本。检测规则、REST/MCP 业务字段与审计链格式保持不变。
- `v0.5.62` 策略状态外部签名锚新增序列链（`anchor_sequence` / `previous_anchor_sha256`）与持久化锚防回滚状态：接收端与离线核验新增 `--...pin-policy-state-anchor-state`，拒绝状态锚整体回放、同序号分叉、跳号、前序失配与地板回退；状态锚签发 CLI 支持链式签发与初始状态输出；未提供新参数时保持 v0.5.61 兼容，服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
- `v0.5.61` 锚钉扎策略状态新增外部根钥签名锚：锚文档绑定 `min_pin_policy_sequence` 与 `pin_policy_sha256` 地板并带自哈希与根钥 Ed25519 签名；接收端与离线核验新增 `--...state-anchor-pin-policy-state-anchor` 及其 `...-signature`，拒绝策略状态回滚、策略序号低于地板与地板处分叉且不改写状态；新增状态锚签发 CLI；未提供新参数时保持 v0.5.57–v0.5.60 兼容，服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
- `v0.5.60` 部署级锚钉扎策略离线签名与持久化防回滚状态：接收端与离线核验新增 `--...anchor-pin-policy` 及其 `-signature`、`-state`，新增策略签发 CLI；策略可强制严格 active 根钥、覆盖锚序号/摘要钉扎并拒绝原始参数冲突；持久化状态拒绝回滚、分叉、跳号与前序失配；报告与 `/healthz` 新增策略字段；未提供新参数时保持 v0.5.57/v0.5.58/v0.5.59 兼容，服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
- `v0.5.59` 外部锚严格 active 根钥校验与部署级锚序号/摘要钉扎：严格 active 开关覆盖锚离线签名验签，签发 CLI 新增 `--require-active-root`；接收端与离线核验新增 `--...-trust-root-state-anchor-min-sequence` 与 `--...-anchor-expect-sha256`，失败关闭且不改写状态，报告与 `/healthz` 新增对应字段；未提供新参数时保持 v0.5.57/v0.5.58 兼容，服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
- `v0.5.58` 外部签名锚新增序列链（`anchor_sequence` / `previous_anchor_sha256`）与持久化锚防回滚状态：接收端新增 `--witness-set-policy-trust-bundle-trust-root-state-anchor-state`，要求状态文件存在并拒绝回滚、同序号分叉、跳号、前序摘要失配与地板回退；签发 CLI 支持链式签发与状态输出；离线核验新增对应参数与报告字段；未提供新参数时保持 v0.5.57 兼容，服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
- `v0.5.57` 信任根公钥策略配置防回滚状态新增外部最低序号锚与离线根钥签名：锚文档绑定最小序列、根配置摘要与 active 根钥并带自哈希，离线签名绑定锚摘要并遵循根钥轮换/吊销状态；接收端新增 `--witness-set-policy-trust-bundle-trust-root-state-anchor` 与 `...-state-anchor-signature`，配置锚时本地状态缺失即失败关闭，状态/配置低于锚地板、锚地板回滚或分叉均拒绝；离线核验新增对应参数与报告字段；无锚模式保持兼容，服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
- `v0.5.56` 信任根公钥策略配置新增序列链与持久化防回滚状态：根配置支持 `root_config_sequence` / `previous_root_config_sha256` 成对哈希链，新增状态文件自哈希与跨进程锁原子推进，接收端新增 `--witness-set-policy-trust-bundle-trust-root-state` 与 `/healthz`/listening 状态字段，拒绝回滚、分叉、跳号与前序摘要失配；离线核验新增 `--policy-trust-bundle-trust-root-state` 与对应报告字段；旧未链接配置兼容但不能搭配状态；服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
- `v0.5.55` 信任根签名根公钥新增策略配置（轮换/吊销/严格 active）：接收端新增 `--witness-set-policy-trust-bundle-trust-root-config` 与 `--require-active-witness-set-policy-trust-bundle-trust-root`，区分 `active` / `previous_public_only` / `revoked` 根钥状态并暴露根配置摘要、active 根钥 ID、签名者根钥状态与三类计数；离线核验新增对应根配置/严格 active 参数与报告字段；保留旧式根公钥列表兼容模式；服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
- `v0.5.54` 信任集信封签名密钥信任根新增 Ed25519 离线签名与多根公钥钉扎：接收端新增 `--witness-set-policy-trust-bundle-trust-config-signature`、可重复 `--witness-set-policy-trust-bundle-trust-root-public-key` 与 `--require-signed-witness-set-policy-trust-bundle-trust-config`，拒绝未知根密钥/摘要不符/签名篡改并暴露签名状态字段；离线核验新增对应签名/根公钥/require 参数与报告字段；新增信任根离线签名 CLI；保留未签名兼容模式；服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
- `v0.5.53` 信任集信封签名密钥升级为多公钥信任根（active/previous_public_only/revoked）：接收端新增 `--witness-set-policy-trust-bundle-trust-config`，启动时按信任根验签信封并拒绝 previous/revoked/untrusted/篡改，`/healthz` 暴露信任根模式、签名者状态、活跃密钥 ID 与信任根摘要；`verify_monitor_alert_checkpoint_witness_set.py` 新增 `--policy-trust-bundle-trust-config` 与 `--require-active-policy-trust-bundle-signer` 并输出信任根状态字段；保留单公钥钉扎与无信封模式兼容；服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
- `v0.5.52` 多见证策略签名信任集新增离线签名信封与序列防回滚：新增 `sign_monitor_alert_checkpoint_witness_set_policy_trust_bundle.py` 签发 Ed25519 bundle，接收端以 `--witness-set-policy-trust-bundle` 系列参数启动验签并持久化 `bundle_sequence`/`bundle_sha256` 状态，拒绝低序列回滚与同序列分叉且失败关闭不污染状态，`/healthz` 暴露信封与状态字段；`verify_monitor_alert_checkpoint_witness_set.py` 支持 `--policy-trust-bundle`、`--policy-trust-bundle-public-key` 与期望 ID/序列，报告输出信封验签与匹配明细；保留 v0.5.51 无信封模式兼容；服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
- `v0.5.51` 多见证策略签名新增密钥信任集轮换与吊销：`monitor_alert_receiver.py` 支持 `--witness-set-policy-trust-config`，区分 `active`/`previous_public_only`/`revoked` 策略签名公钥，启动期只接受当前 `active` 签名并失败关闭 `previous`、`revoked` 与未知密钥，`/healthz` 暴露信任模式、当前 active 密钥、信任集摘要与签名者状态；`verify_monitor_alert_checkpoint_witness_set.py` 支持 `--policy-trust-config` 与 `--require-active-policy-signer`，默认允许历史 `previous_public_only` 离线验签、强制 active 时拒绝非 active、始终拒绝 revoked/未知密钥；保留 v0.5.50 单公钥模式兼容；服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
- `v0.5.50` 多见证集合新增 Ed25519 策略签名、策略序列防回滚/分叉与离线策略核验：`sign_monitor_alert_checkpoint_witness_set.py` 签发绑定配置规范摘要的策略信封；`monitor_alert_receiver.py` 以 `--witness-set-policy`/`--witness-set-policy-public-key`/`--witness-set-policy-state` 在启动期验签并持久化单调序列，低序列回滚与同序列分叉失败关闭，`healthz` 暴露策略与状态字段；`verify_monitor_alert_checkpoint_witness_set.py` 支持 `--policy`/`--policy-public-key` 及期望策略 ID/序列校验；保留 v0.5.49 无策略兼容；服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
- `v0.5.49` 透明日志监控告警接收检查点新增多见证严格多数法定人数与见证集离线核验：`monitor_alert_receiver.py` 支持 `--witness-set-config`/`--witness-receipt-dir`，要求至少 2 个独立见证且 `quorum` 为严格多数，任一见证回滚/分叉一票否决、不足法定人数失败关闭、落后见证前向补锚、原子缓存并清理陈旧回执，`healthz` 与告警响应暴露法定人数与见证明细；新增 `verify_monitor_alert_checkpoint_witness_set.py` 离线核验见证集；保留 v0.5.48 单见证兼容；服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
- `v0.5.48` 透明日志监控告警接收检查点新增独立 Ed25519 见证服务与成对回滚/分叉失败关闭：`monitor_alert_checkpoint_witness.py` 单调锚定接收检查点并签发签名见证回执，拒绝回滚/分叉；接收服务接入可选 `--witness-url/--witness-public-key/--witness-id/--witness-token/--witness-timeout/--witness-bootstrap`，`healthz` 与告警响应暴露见证状态；新增 `verify_monitor_alert_checkpoint_witness.py` 离线验签；服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
- `v0.5.47` 透明日志监控告警接收账本新增 Ed25519 签名检查点：每次落账原子更新检查点，启动/每请求防截断、替换、分叉与缺检查点失败关闭，账本领先检查点时前向重签恢复；`GET /healthz` 与 `POST /v1/alert` 暴露检查点摘要/链头；新增 `--init-checkpoint` 补签与 `verify_monitor_alert_receipt.py --checkpoint` 离线核验；服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
- `v0.5.46` 透明日志监控新增告警幂等接收服务与签名回执：`scripts/monitor_alert_receiver.py` 提供 `POST /v1/alert` 与 `GET /healthz`，钉扎告警公钥验签并校验告警摘要/签名者请求头，支持可选 Bearer token、Content-Type 与请求体上限；按 `alert_sha256` 幂等去重，首次 201、重复 200，签发 `frame_pilot_monitor_alert_receipt` Ed25519 回执并写入带 `ledger_seq`/`prev_hash`/`record_hash` 哈希链的只追加账本，坏账本启动失败关闭；新增 `scripts/verify_monitor_alert_receipt.py` 离线验签并可选绑定原始信封与账本（退出码 0/1/2）；服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
- `v0.5.45` 透明日志监控新增签名告警信封与外部 webhook 投递：失败告警先写本地 JSONL，再以 Ed25519 签名信封（绑定 `alert_sha256`、发送方 `sender_key_id` 与每次尝试结果）POST 到 `--alert-webhook`，支持指数退避重试、4xx 不重试、禁止重定向、可选 Bearer token 与 `--alert-delivery-log` 投递审计，投递失败失败关闭返回 2；新增 `scripts/verify_monitor_alert.py` 离线验签 CLI（退出码 0/1/2）；调度器透传参数，服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
- `v0.5.44` 透明日志监控证明升级 `attestation_version=2` 序列链：新增 `attestation_sequence` 与 `previous_attestation_sha256`（上一份完整证明含签名规范 JSON SHA-256），`verify_monitor_attestation` 校验序号连续、上一份证明摘要与签名、log_id/checkpoint_key_id/签名者一致并输出 `chain_valid` 等字段；`transparency_log_monitor.py` 新增 `--attestation-sequence`/`--previous-attestation`，调度器自动串联并启动期逐份预检已有证明链与状态摘要（失败返回 2）；`verify_monitor_attestation.py` 与 `verify_signer_audit_log.py` 新增链参数与报告字段；新增 `scripts/verify_monitor_attestation_chain.py` 目录级整链校验 CLI（退出码 0/1/2）；兼容 v1 证明校验，服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
- `v0.5.43` 透明日志监控证明新增 Ed25519 签名与离线验签：`scripts/transparency_log_monitor.py` `--attestation-key`/`--attestation-out` 生成 `frame_pilot_transparency_monitor_attestation` 绑定报告摘要与多镜像一致声明，失败报告最高树为 null；`--alert-file` 失败追加 JSONL 告警；新增顺序调度器 `scripts/transparency_log_monitor_scheduler.py` 与离线验签 CLI `scripts/verify_monitor_attestation.py`；`verify_signer_audit_log.py` 支持监控证明校验并在有外部锚定回执时强制绑定 `log_id`/`checkpoint_key_id`/`highest_tree_size`/`highest_root_hash`，结构非法返回 2、验签/摘要/声明/绑定不一致返回 1；未使用监控参数时报告结构兼容；服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
- `v0.5.42` 外部透明日志新增 RFC 6962 一致性证明与多镜像检查点交叉监控：`scripts/external_anchor.py` 新增 `consistency_proof`/`verify_consistency_proof`/`verify_consistency_document`/`fetch_consistency_proof`，`scripts/transparency_log_service.py` 新增 `GET /v1/consistency/<first>/<second>`（顺序非法 400、越界 404），`scripts/transparency_log_monitor.py` 可配置多个 `--mirror NAME=URL` 并校验同树同根、不同树一致性证明、历史状态单调与树增长一致性，检出 split-view、镜像回滚与树差超限；状态损坏/集合不符/参数非法返回 2，一致性/回滚/分叉失败返回 1 且不推进状态；`verify_signer_audit_log.py` 联合验证与外部锚定回执行为、服务端接口、归档、审计证据包、REST/MCP 与规则行为不变。
- `v0.5.40` 外部检查点采集器新增 `--witness-signer-audit-preflight-record` 在采集成功后原子写出启动期绑定预检记录（`record_version=1`、`record_type="frame_pilot_signer_call_audit_binding_preflight"`、`summary`、`summary_sha256`），预检失败零写入、`--verify-only` 不写；离线脚本 `scripts/verify_signer_audit_log.py` 新增 `--preflight-record`，与 `--write-manifest` 生成 `manifest_version=2` 清单并嵌入 `preflight_record` 块（`record_version`/`record_file`/`record_sha256`/`summary_sha256`/`summary`，纳入 `manifest_sha256`），`--manifest-file [--preflight-record]` 同时校验整链、最终尾部、绑定前缀与预检摘要全部 `sources` 日志前缀并可选比对独立记录文件摘要；预检摘要须 `checked=true`、计数自洽且一致性标志全真，预检记录非法返回 2，来源或记录文件不符返回 1；无预检记录仍生成 v1 清单兼容，报告新增 `verification_manifest_preflight_*` 字段；服务端接口、归档格式、审计证据包、REST/MCP 与规则行为不变。
- `v0.5.39` 外部检查点采集器启动期绑定预检新增跨种类 witness/anchor 状态一致性：对每个签名与绑定校验通过的既有锚点，比对 `witness_seq`/`witness_hash`/`archive_seq`/`entry_hash`/`updated_at` 与全部已验证 witness 的对应状态字段，不一致报 `witness anchor state mismatch` 退出码 2 且零签名器调用、零拉取、零写入；拦截单锚点回退旧版本、多锚点同时回退同一旧状态与仅回拨锚点时间戳；`consistency` 新增 `anchor_witness_state_checked`/`anchor_witness_state_consistent`；旧版无绑定来源与 legacy 锚点兼容，服务端接口、归档格式、审计证据包、REST/MCP 与规则行为不变。
- `v0.5.38` 外部检查点采集器增强启动期审计绑定预检：摘要新增 `candidates` 与 `consistency` 逐项列明主归档/镜像/锚点状态与计数；任一既有来源带签名绑定而其他既有来源无绑定/缺 `witness.json`/主归档缺失时报 `signer call audit binding presence mismatch`，主归档与镜像或多锚点绑定条数/链头不同报 `witness archive audit binding divergence`/`witness anchor audit binding divergence`，均在签名器调用、拉取与写入前退出码 2 零写入；旧版全部无绑定来源与尚未创建的新镜像/新锚点继续兼容；`--verify-only` 不执行预检；服务端接口、审计证据包、REST/MCP 与规则行为不变。
- `v0.5.37` `scripts/verify_signer_audit_log.py` 新增联合验证清单：`--binding-file witness.json [--anchor-binding-file anchor.json] --write-manifest manifest.json` 在 witness/锚点绑定与最终日志尾部全部通过后写出带 `manifest_sha256` 的版本化 JSON 清单（`bindings[]` 记录 `witness`/`witness_anchor` 前缀条数与链头，失败不写出）；`--audit-log ... --manifest-file manifest.json` 单命令同时校验清单摘要、整条哈希链、最终 `records`/`chain_head_hash` 与全部绑定前缀，截断尾部（绑定仍绿）也会被最终条数/链头拒绝；清单缺失/结构/版本/边界/重复来源/摘要非法返回 2，清单与绑定/期望参数互斥；报告新增 `verification_manifest_file`/`verification_manifest_integrity_valid`/`verification_manifest_sha256`/`verification_manifest_bindings`/`verification_manifest_written`；既有独立绑定/期望行为、服务端接口、采集器归档格式、审计证据包、REST/MCP 与规则行为不变。
- `v0.5.36` 外部检查点采集器在调用外部签名器、拉取与写入前增加启动期绑定预检：读取当前 witness（或最近带绑定历史记录，含封存段）与既有外部锚点中的审计日志前缀绑定，验证其签名/公钥/吊销后核对 `--witness-signer-audit-log` 对应条数的 `record_hash`；整链替换、截断不足、未启用审计日志或绑定签名非法均退出码 2 失败关闭且零签名器调用、零拉取、零归档/状态写入；旧版无绑定兼容；成功摘要新增 `witness_signer_audit_binding_preflight`；`--verify-only` 不读取调用审计日志；服务端接口、审计证据包格式、REST/MCP 与规则行为不变。
- `v0.5.35` 外部检查点采集器将外部签名器调用审计日志链前缀绑定进签名 witness 与外部锚点：`witness.json` 与 `witness_history.jsonl` 新增 `signer_call_audit_chain_version`/`signer_call_audit_prefix_records`/`signer_call_audit_prefix_head_hash` 字段（截至 describe 完成、witness 签名前），外部锚点新增同组字段（截至 witness/manifest 签名完成、锚点签名前），均进入 Ed25519 签名、witness 历史哈希与外部锚点保护；`--verify-only` 报告新增 `witness_signer_call_audit_prefix`；`scripts/verify_signer_audit_log.py` 新增 `--binding-file`、`--expect-prefix-records`/`--expect-prefix-head` 与报告字段 `bound_prefix_valid`，检出整份日志被替换为另一条自洽链、前缀不匹配或截断；旧版无绑定记录兼容，`--verify-only` 不读取调用审计日志；服务端接口、审计证据包格式、REST/MCP 与规则行为不变。
- `v0.5.34` 外部检查点采集器为外部签名器调用审计日志增加 SHA-256 哈希链并新增独立离线校验脚本：审计记录升至 `audit_version=2`，新增 `prev_hash`（首条为 64 个 `0`）与 `record_hash`（除自身外全部字段规范 JSON 的 SHA-256）；非 `verify-only` 采集追加前完整校验既有日志，坏链/截断/旧 v1 记录报 `witness signer audit log chain invalid: line N: ...` 并退出码 2，不调用签名器、不拉取、不写归档；摘要 `witness_signer_audit` 新增 `chain_version`/`chain_genesis_hash`/`chain_head_hash`/`chain_length`；`scripts/verify_signer_audit_log.py` 独立离线校验并支持 `--expect-head`/`--expect-records`/`--allow-empty`/`--out`，有效返回 0、无效返回 1、参数或写报告失败返回 2；`--verify-only` 不读取调用审计日志；服务端接口、审计证据包格式、REST/MCP 与规则行为不变。
- `v0.5.33` 外部检查点采集器将签名钉扎清单绑定进已签名见证：使用 `--witness-signer-pin-file` 写入 witness 时新增 `signer_pin_bundle_version`/`signer_pin_bundle_seq`/`signer_pin_bundle_sha256`/`signer_pin_bundle_policy_id`/`signer_pin_bundle_signer_key_id` 字段并随 witness 签名、历史链与外部锚点受保护；取得状态锁后、拉取前从 witness 与活动/封存见证历史逆序读取绑定高水位，状态文件被删除或回滚时仍以 `pin bundle replay detected: bundle_seq X is lower than witnessed Y` 或 `pin bundle sequence divergence detected at bundle_seq X against witnessed binding` 退出码 2 零写入；摘要 `witness_pin_bundle_state` 新增 `witness_binding_status`/`witness_bound_bundle_seq`，`witness` 新增 `signer_pin_bundle_bound`/`signer_pin_bundle_seq`/`signer_pin_bundle_sha256`/`signer_pin_bundle_policy_id`；`--verify-only` 校验绑定字段完整性并拒绝见证历史内绑定序号回滚/同序号分叉；未启用清单时行为不变，服务端接口、审计证据包格式、REST/MCP 与规则行为不变。
- `v0.5.32` 外部检查点采集器为外部签名器增加调用审计与调用次数上限：新增 `--witness-signer-audit-log`（`AUDIT_WITNESS_SIGNER_AUDIT_LOG`）按 JSONL 追加记录每次 `describe`/`sign` 的角色、操作、结果、退出码、耗时、`key_id` 与可执行文件名（不落 payload/签名/stdout/stderr/私钥），新增 `--witness-signer-max-calls`（`AUDIT_WITNESS_SIGNER_MAX_CALLS`，默认 0 不限制）在启动子进程前限制调用总数，超限报 `witness signer call budget exceeded: limit N` 并退出码 2 零写入、日志记 `denied_budget`；日志写入失败同样预检退出码 2；成功采集摘要新增 `witness_signer_audit`（计数、`max_calls`、`log_enabled`/`log_path`、`records_written` 与按角色统计），`--verify-only` 未提供签名器命令时不调用签名器不写日志；服务端接口、审计证据包格式、REST/MCP 与规则行为不变。
- `v0.5.31` 外部检查点采集器为钉扎清单防重放状态增加跨进程文件锁：新增 `--witness-signer-pin-state-lock-timeout`（默认 30 秒，可读取 `AUDIT_WITNESS_SIGNER_PIN_STATE_LOCK_TIMEOUT`，非法值退出码 2），以独占锁 `<state>.lock` 覆盖拉取、写入与状态持久化全过程；加锁后二次读取状态并复核序号/指纹，并发采集推进后低序号重放或同序号分叉仍在拉取前退出码 2，等待超时同样退出码 2；摘要 `witness_pin_bundle_state` 新增 `lock_path`/`lock_wait_ms`，`--verify-only` 不涉及锁；服务端接口、审计证据包格式、REST/MCP 与规则行为不变。
- `v0.5.30` 外部检查点采集器为签名钉扎清单增加单调序号防重放：清单新增 `bundle_seq`（旧清单默认 0 兼容），新增 `--witness-signer-pin-state`（默认 `<out-dir>/signer_pin_state.json`）记录已接受序号与 `bundle_sha256`；低序号重放报 `pin bundle replay detected`，同序号不同指纹报 `pin bundle sequence divergence detected`，损坏状态同样预检退出码 2 零写入；成功采集后原子推进状态（`initialized`/`advanced`/`unchanged`），采集摘要新增 `witness_pin_bundle_state`；`--verify-only` 忽略清单与状态；服务端接口、审计证据包格式、REST/MCP 与规则行为不变。
- `v0.5.29` 外部检查点采集器新增版本化签名钉扎策略清单：`--witness-signer-pin-file` 指向含 `bundle_version`/`policy_id`/`key_pin_policy`/UTC 有效期/三角色 `pins`/Ed25519 签名的 `pinned-signers.json`，`--witness-signer-pin-trust-public-key`（可重复）指定信任的清单签名公钥；预检校验签名者信任、`key_id` 推导、签名、`bundle_sha256` 与 `not_before <= now <= expires_at`，失败退出码 2 零写入；清单策略与显式策略冲突报 `pin bundle key_pin_policy ... conflicts with --witness-key-pin-policy ...`，清单钉扎与命令行显式钉扎合并去重生效；采集摘要新增 `witness_pin_bundle`（`policy_id`/`bundle_sha256`/`signer_key_id`/有效期/各角色钉扎数量），`--verify-only` 忽略清单；服务端接口、审计证据包格式、REST/MCP 与规则行为不变。
- `v0.5.28` 外部检查点采集器新增签名器公钥钉扎策略 `--witness-key-pin-policy {any,pinned}` 与三类角色钉扎公钥 `--witness-signer-public-key`/`--witness-manifest-signer-public-key`/`--witness-anchor-signer-public-key`：显式提供钉扎列表的角色活动签名器公钥必须命中列表，支持多公钥轮换窗口；`pinned` 要求写入路径全部活动签名角色均具备钉扎且匹配，缺失、不匹配或非法公钥在拉取与创建目录前退出码 2 零写入；钉扎同时约束文件私钥与外部签名器，`--verify-only` 忽略钉扎策略；采集摘要顶层新增 `witness_key_pin_policy`，`witness` 新增 `witness_signer_key_pinned`/`manifest_signer_key_pinned`/`anchor_signer_key_pinned`；服务端接口、审计证据包格式、REST/MCP 与规则行为不变。
- `v0.5.27` 外部检查点采集器新增进程外 Ed25519 签名器协议与 `--witness-key-custody-policy {any,external}`：三类角色可用 `--witness-signer-command` / `--witness-manifest-signer-command` / `--witness-anchor-signer-command`（或对应 `AUDIT_WITNESS_*SIGNER_COMMAND` 环境变量）通过 stdin/stdout JSON 行调用独立进程执行 `describe`/`sign`，采集器不读取私钥文件并在本地重新验签每次返回的签名；`external` 策略要求写入路径全部活动签名角色均由外部签名器托管，文件私钥或缺失签名器退出码 2、不拉取不写入；采集摘要顶层新增 `witness_key_custody_policy`，`witness` 新增 `witness_signer_custody`/`manifest_signer_custody`/`anchor_signer_custody`；`--verify-only` 忽略托管策略；服务端接口、审计证据包格式、REST/MCP 与规则行为不变。
- `v0.5.26` 外部检查点采集器新增 `--witness-role-separation-policy {compat,strict}` 严格角色分离策略：`strict` 写入要求显式三类角色私钥与角色信任公钥且 `key_id` 两两不同（缺项或复用退出码 2、不拉取不写入），`strict` 校验要求显式角色信任公钥且归档内 witness/清单侧车/锚点实际签名密钥两两不同，否则 `valid=false` 并报 `witness role separation: ...`；verify 报告顶层与 `archives` 新增 `witness_role_separation_policy`/`witness_role_separation_valid`/`witness_role_separation_errors`，采集摘要同步输出，默认 `compat` 兼容共享 witness 密钥归档，服务端接口、审计证据包格式、REST/MCP 与规则行为不变。
- `v0.5.25` 外部检查点采集器支持 witness / 清单侧车 / 外部锚点角色分离 Ed25519 签名密钥与信任隔离：新增 `--witness-manifest-signing-key`（`AUDIT_WITNESS_MANIFEST_SIGNING_KEY_PATH`）、`--witness-anchor-signing-key`（`AUDIT_WITNESS_ANCHOR_SIGNING_KEY_PATH`）及可重复 `--witness-manifest-public-key`、`--witness-anchor-public-key`；角色私钥省略时回退共享 `--witness-signing-key`，角色信任列表省略时回退 `--witness-public-key`，显式列表不跨角色借用公钥；写入前按角色校验既有清单/锚点签名，`--witness-revoked-key-id` 分别拒绝三类已吊销签名密钥（`witness history manifest signing key revoked` / `witness anchor signing key revoked` / `witness signing key revoked`）且零写入；采集摘要新增 `history_manifest_signature_key_id`/`anchor_signature_key_id`/`manifest_signing_key_separated`/`anchor_signing_key_separated`；服务端接口、审计证据包格式、REST/MCP 与规则行为不变。
- `v0.5.24` 外部检查点采集器新增时间戳完整性保护：witness/历史/清单/侧车/锚点时间戳必须为严格 UTC ISO-8601；见证历史 `witnessed_at` 单调不减，回退报 `witness history timestamp rollback detected`；锚点 `updated_at` 必须等于对应见证记录 `witnessed_at` 且签名 `signed_at==updated_at`；清单侧车签名时间不得早于清单更新时间、清单更新时间不得早于最后封存见证记录；采集与锚点准备阶段拒绝时钟回滚，运行期校验失败报 `witness history timestamp rollback detected` / `witness anchor timestamp mismatch` / `witness anchor signature signed_at mismatch` / `witness history manifest signature: signed_at precedes manifest updated_at` / `witness history manifest updated_at precedes last sealed witness record`；服务端接口、审计证据包格式、REST/MCP 与规则行为不变。
- `v0.5.23` 外部检查点采集器将外部回滚锚点缺失改为默认失败关闭：配置的 `--witness-anchor` 文件不存在且未显式传入 `--witness-anchor-bootstrap` 时 CLI 预检返回 2（库级抛 `witness anchor missing`），不创建锚点/归档或修改已有归档；`--witness-anchor-bootstrap` 仅允许创建缺失锚点，已有锚点仍严格验签/吊销/回滚/分叉预检；多个 `--witness-anchor` 写入前与 `--verify-only` 强制状态一致（`witness_seq`/`witness_hash`/`archive_seq`/`entry_hash`），不一致报 `witness anchors diverge`，verify 报告顶层与 `archives` 新增 `witness_anchor_count`/`witness_anchor_consistent`，采集摘要新增 `anchors_created`/`anchor_bootstrap`；服务端接口、审计证据包格式、REST/MCP 与规则行为不变。
- `v0.5.22` 外部检查点采集器为外部回滚锚点 `--witness-anchor` 增加嵌入式 Ed25519 签名（`anchor_signature_version=1`，字段 `signed_at`/`witness_key_id`/`witness_public_key`/`signature`，签名覆盖锚点除 `signature` 外全部字段的规范 JSON）；写入时主归档与镜像校验并同步已签名锚点，拒绝字段篡改、签名非法、错误公钥、吊销、回滚、同序号分叉与历史不匹配；`--verify-only` 强制校验锚点签名并新增 `witness_anchor_signed`/`witness_anchor_signature_verified`/`witness_anchor_signature_key_ids` 及逐锚点 `signature_verified` 字段，缺失/篡改/错误公钥/吊销均失败关闭，v0.5.21 无签名锚点在下次带见证私钥采集时自动补签；服务端接口、审计证据包格式、REST/MCP 与规则行为不变。
- `v0.5.21` 外部检查点采集器为见证历史分段清单增加独立 Ed25519 侧车签名 `witness_history_manifest.sig`（`manifest_sig_version=1`），签名覆盖 `witness_history_manifest.json` 原始字节 SHA-256，写入/补签/镜像修复时主归档与全部副本原子同步；`--verify-only` 强制校验侧车签名、吊销、字节摘要与跨副本一致性，新增 `witness_history_manifest_signed`/`witness_history_manifest_signature_verified`/`witness_history_manifest_signature_key_id`/`witness_history_manifest_signature_signed_at` 报告字段；缺失/篡改/非规范字节/错误公钥/吊销均失败关闭，v0.5.20 无签名清单在下一次带见证私钥采集时自动补签，补签前离线校验失败关闭；服务端接口、审计证据包格式、REST/MCP 与规则行为不变。
- `v0.5.20` 外部检查点采集器新增见证历史链分段归档 `--witness-history-max-records N`：活动 `witness_history.jsonl` 超过阈值时按 N 条封存到 `witness_history_segments/segment_00000001.jsonl` 等不可变段文件，并以 `witness_history_manifest.json` 记录段边界、首尾哈希与文件 sha256；主归档与镜像同步段文件/manifest/活动历史，落后镜像自动补齐缺失段；`--verify-only` 顺序校验 manifest、段文件哈希与规范字节、跨段哈希链/逐条签名/归档绑定/锚点与跨副本段布局，新增 `witness_history_manifest_present`/`witness_history_segment_count`/`witness_history_sealed_count`/`witness_history_active_count`/`witness_history_segments_verified` 报告字段；旧单文件历史与 legacy v1 归档保持兼容，服务端接口、审计证据包格式、REST/MCP 与规则行为不变。
- `v0.5.19` 外部检查点采集器新增追加式见证历史链 `witness_history.jsonl` 与外部回滚锚点 `--witness-anchor`：见证升级为 `witness_version=2`（`witness_seq` + `prev_witness_hash` 哈希链，历史每条记录独立签名并绑定归档行），每次采样/补签/镜像修复向主归档与全部镜像原子写入同一份历史并更新 `witness.json`，`--verify-only` 逐条校验历史结构、哈希链、签名、吊销与归档绑定，并支持锚点作为历史下界检出归档整体回滚；锚点写入单调更新并拒绝回滚/同序号分叉/历史不匹配；legacy v1 无历史见证归档保持兼容并可同状态升级为 v2；服务端接口、审计证据包格式、REST/MCP 与规则行为不变。
- `v0.5.18` 外部检查点采集器新增独立 Ed25519 见证签名：`--witness-signing-key` / `AUDIT_WITNESS_SIGNING_KEY_PATH` 与 `--witness-key-id` 在每个副本原子写入绑定当前归档头（`archive_seq`/`file`/`sha256`/`prev_hash`/`entry_hash`/`saved_at`）的 `witness.json`；`--verify-only` 支持可重复 `--witness-public-key` 与 `--witness-revoked-key-id`，报告新增 `witness_present`/`witness_required`/`witness_verified`/`witness_key_id`/`witness_public_key`/`witnessed_at`/`witness_archive_seq` 与逐副本见证校验结果；缺失/非法/头不匹配/签名篡改/错误公钥/吊销/可信见证公钥配置缺失均失败关闭，已有见证归档无见证私钥拒绝推进/修复，旧无见证归档保持兼容并可在同状态采集时补签；服务端接口、审计证据包格式、REST/MCP 与规则行为不变。
- `v0.5.17` 新增 `GET /api/v1/audit/export/stream`（仅 `admin`）流式 NDJSON 审计证据包导出：先写临时文件再分块流式响应，服务端内存不随条目总量增长，临时文件在响应结束或断开后清理；行顺序固定为 `header` → 逐条 `entry` → `manifest` → `anchor_evidence` → `end`，`manifest` 与 `/api/v1/audit/export` 同结构同签名；离线 `verify_audit_bundle.py --bundle-stream` 逐行校验且内存有界，缺少/重复/乱序记录、截断缺 `end`、`entry_count` 不符、manifest 后追加条目或 `end` 后尾随数据均失败。
- `v0.5.16` 外部检查点采集器新增可重复 `--mirror-dir` 多副本外部见证：各副本共享同一历史前缀，跨副本分叉在写入前即判定 `archive divergence detected` 并拒绝写入；镜像目录缺失或落后时从领先副本原子追赶修复（`status="repaired"`、`repaired_dirs`、逐副本 `targets`），主归档也可由领先镜像修复；`--verify-only` 增加跨副本逐行一致性与逐副本签名校验（`mirror_dirs`/`mirror_count`/`mirrors_consistent`/`archives`）；单副本归档格式、服务端接口、审计写入与规则行为不变。
- `v0.5.15` 新增运维侧 `scripts/fetch_audit_checkpoint.py`：拉取 `GET /api/v1/audit/checkpoint` 并按 Ed25519（多公钥/吊销 key_id/签名 CRL）或 HMAC 验签（默认拒绝 unsigned），写入外部只追加归档（不可变编号快照 + `index.jsonl` 哈希链 + `latest.json`），拒绝回滚/分叉/同 seq 状态漂移、同状态幂等不重复追加，并提供 `--verify-only` 离线校验归档完整性与全部签名；服务端接口、审计写入与规则行为不变。
- `v0.5.14` 新增 `GET /api/v1/audit/checkpoint`（仅 `admin`）返回紧凑的带签名审计链头检查点；离线 `verify_audit_bundle.py` 新增 `--checkpoint` / `--require-signed-checkpoint` 与 `checkpoint_check` 报告块，可验证检查点 Ed25519/HMAC 签名、信任公钥与吊销，并对比证据包 `last_seq`/`head_hash`/`checked_lines`/`legacy_entries` 检出“审计+锚点+历史整体回滚到旧一致快照”的完整回滚；未传 `--checkpoint` 时保持旧行为，REST 检测、审计写入、状态/指标与规则行为不变。
- `v0.5.13` 证据包新增顶层 `anchor_evidence`（当前锚点与追加式锚点历史原始证据，不含密钥），离线 `verify_audit_bundle.py` 新增 `anchor_check` 报告块：独立重放锚点签名（HMAC / Ed25519 信任公钥与吊销、key_id/public_key 校验）、完整重放锚点历史链，交叉核对 manifest 摘要，离线检出锚点/历史联合回滚（`rollback_detected=true`、`anchor rollback detected`）与篡改；旧证据包无 `anchor_evidence` 时保持兼容并通过 `provided=false` 标识；REST 检测、审计写入、状态/指标与规则行为不变。
- `v0.5.12` 新增追加式锚点历史链（`AUDIT_ANCHOR_HISTORY_PATH`，须与 `AUDIT_ANCHOR_PATH` 同时配置且路径互不冲突）：每次锚点更新后追加带 `history_seq`/`prev_hash`/`entry_hash` 的链式历史快照；`verify`/`export` 新增 `anchor_history` 评估块，可检出审计日志与锚点被一起回滚（`anchor rollback detected`）、历史落后/链头不一致/尾部不一致/历史超审计链头/历史缺失/为空/篡改；`/audit/status` 新增 `anchor_history_configured`，`/metrics` 新增 `ecommerce_compliance_audit_anchor_history_configured`；历史写入失败按锚点失败处理并拒绝记录；未配置新变量时行为与 v0.5.11 完全一致，REST 检测字段与规则行为不变。
- `v0.5.11` 新增 Ed25519 签名吊销列表（CRL）与运行期热加载（`AUDIT_SIGNING_REVOCATION_LIST_PATH`、`AUDIT_SIGNING_REVOCATION_PUBLIC_KEY` / `_PATH`）：按文件 stat 变更验签加载，`crl_version` 防回滚、同版本内容防冲突、`next_update` 过期失败关闭；与静态 `AUDIT_SIGNING_REVOKED_KEY_IDS` 取并集；当前密钥被 CRL 吊销时停签并拒写，旧锚点报 `anchor signing key revoked`，CRL 无效时锚点报 `revocation list invalid`；`/audit/status` 新增 `revocation_list_*` 字段，`/metrics` 新增 `ecommerce_compliance_audit_revocation_list_configured`/`_version`/`_loads_total`；新增 `scripts/sign_revocation_list.py`，离线 `verify_audit_bundle.py` 新增 `--revocation-list`/`--revocation-public-key` 与 `revocation_list_valid`/`revocation_list_version`/`revocation_list_expired`；旧证据包、静态吊销与无 CRL 部署保持兼容，REST 检测字段与规则行为不变。
- `v0.5.10` 新增 Ed25519 签名密钥吊销（`AUDIT_SIGNING_REVOKED_KEY_IDS`）：被吊销旧密钥的锚点报 `anchor signing key revoked`（即使仍在信任库）；当前签名密钥被吊销或配置非法时审计 `unhealthy` 并拒绝写入/停止签名；离线脚本新增 `--revoked-key-id` 与 `manifest_signature="revoked"`/`key_revoked`/`revoked_key_count`；`/audit/status` 新增 `revoked_key_count`/`revoked_key_ids`，`/metrics` 新增 `ecommerce_compliance_audit_revoked_keys`；旧锚点/历史证据包与 HMAC/未签名包保持兼容，REST 检测字段与规则行为不变。
- `v0.5.9` 新增 Ed25519 签名密钥轮换与多公钥信任库（`AUDIT_SIGNING_TRUSTED_PUBLIC_KEYS` / `AUDIT_SIGNING_TRUSTED_PUBLIC_KEYS_PATH`）；锚点新增 `public_key` 并纳入签名；离线脚本 `--public-key` 可重复并新增 `--public-key-dir`，报告新增 `trusted_key_count`；`/audit/status` 新增 `trusted_public_key_count`/`trusted_key_ids`，`/metrics` 新增 `ecommerce_compliance_audit_trusted_public_keys`；信任库配置错误失败关闭，旧 v0.5.8 锚点与历史证据包保持兼容，REST 检测字段与规则行为不变。
- `v0.5.8` 新增可选 Ed25519 非对称签名（证据包 manifest 与链头锚点），manifest 新增 `signature_algorithm`/`key_id`/`public_key`，离线脚本新增 `--public-key`，新增 `scripts/generate_audit_signing_key.py`；`/audit/status` 新增 `signature_algorithm`/`signing_configured`/`signing_key_id`，`/metrics` 新增 `ecommerce_compliance_audit_signing_configured`；旧 HMAC 与未签名包保持兼容，REST 检测字段与规则行为不变。
- `v0.5.7` 新增 `GET /api/v1/audit/status`、`/healthz` 的 `audit` 概览与 `degraded` 状态、`/metrics` 的 `ecommerce_compliance_audit_*` 指标；新增可选 `AUDIT_FAIL_CLOSED=1` 与错误码 `1006`（HTTP 503）；默认关闭失败关闭，检测请求/成功响应字段与规则行为不变。
- `v0.5.6` 新增 `GET /api/v1/audit/export` 审计证据包导出（仅 `admin`，`manifest` 带可选 HMAC 签名，返回全部解析条目）与离线脚本 `scripts/verify_audit_bundle.py`；REST 检测、审计校验与错误码不变。
- `v0.5.5` 新增可选 `AUDIT_ANCHOR_PATH` 链头锚点文件与 `verify` 的 `anchor` 字段；每次记录/轮转后原子更新锚点（配 `AUDIT_HMAC_KEY` 时带 HMAC 签名），可检出尾部截断、整链重写、锚点缺失/损坏/签名无效；未配置时不改变原有校验/响应字段，REST 检测字段不变。
- `v0.5.4` 新增 `GET /api/v1/audit/entries` 审计明细检索（时间窗、租户、端点、风险等级、状态码、request_id 过滤，`offset`/`limit` 分页，跨全部归档段读取，最新在前）；`tenant` 角色只能查看本租户，`admin` 可看全部；REST 检测字段不变、错误码沿用 1002/1005。
- `v0.5.3` 新增可选 `AUDIT_MAX_BYTES` 审计轮转与归档段（`audit.jsonl.00000001`…），跨段延续同一哈希链；`GET /api/v1/audit/verify` 与 `GET /api/v1/audit/summary` 自动覆盖全部归档段，`verify` 新增 `max_bytes`/`segment_count`/`segments` 字段、`errors[].segment` 字段；REST 检测字段不变。
- `v0.5.2` 审计条目新增 `seq`/`prev_hash`/`entry_hash` 防篡改哈希链，支持可选 `AUDIT_HMAC_KEY`，新增 `GET /api/v1/audit/verify`（仅 admin）；API 与 MCP 共用旁路文件锁串行写审计；旧审计记录按 `legacy_entries` 兼容，REST 检测字段不变。
- `v0.5.1` 为 MCP 工具链补齐可选 `X-API-Key` 鉴权、独立限流与统一 JSONL 审计；REST 请求/响应字段不变，审计条目新增 `transport` 字段（向后兼容）。MCP HTTP 仅从 `X-API-Key` 取租户密钥，不消费 Caddy 的 `Authorization: Bearer`
- `v0.5.0` 新增 `API_KEYS` 多租户鉴权、分租户限流、`AUDIT_LOG_PATH` 审计留痕与 `GET /api/v1/audit/summary`；旧 `API_KEY` 与原有检测字段保持兼容，新增错误码 `1005`（HTTP 403）。
- `v0.4.1` 只调整 Docker 部署与 MCP 监听参数，REST 请求/响应字段不变，可直接替换 `v0.4.0`。
- `hit_rules[].scope` 为新增字段，旧字段保持不变，属于向后兼容变更。
- 新增 `options.industry` / `options.platform` 为可选参数，不传时行为与旧版一致（`general` + `douyin`）。
- 删除字段、改名字段或改变默认语义，必须升级 `/api/v1` 路径版本号。
