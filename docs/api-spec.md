# 电商直播话术合规校验服务 · 接口契约 v0.4.1

固定输入输出格式，所有调用方（开发者、Agent、第三方系统）按本标准对接。

## 1. 请求规范

- 接口路径：`/api/v1/ecommerce/compliance/check`
- 请求方式：`POST`
- Content-Type：`application/json`
- 文本长度上限：5000 字符（`MAX_TEXT_LENGTH` 可配置，超出返回 1001）
- 限流：单实例 10 次/分钟/IP（`RATE_LIMIT_PER_MINUTE` 可配置，`0` 关闭）
- 鉴权：配置 `API_KEY` 后需带请求头 `X-API-Key`，未配置不校验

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
    "rule_version": "v1.6",
    "update_date": "2026-12-08",
    "group_count": 24,
    "keyword_count": 371,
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
        "keyword_count": 43,
        "pattern_count": 5
      }
    ]
  }
}
```

只返回类目、法规依据与词条/正则数量，具体词表由 `rules/ecommerce_rules.json` 维护。

## 5. 错误码约定

| code | HTTP | 说明 |
|---|---|---|
| 0 | 200 | 检测成功 |
| 1001 | 200 | 文本为空、超长，或批量参数不合法 |
| 1002 | 200 | 请求参数格式错误，或 `industry`/`platform` 取值不支持 |
| 1003 | 429 | 触发限流（响应头带 `Retry-After`） |
| 1004 | 401 | 未通过 `X-API-Key` 校验（仅启用鉴权时） |
| 5000 | 500 | 服务内部错误 |

业务错误统一返回 HTTP 200，调用方以 `code` 为准；限流与鉴权为传输层拦截，使用 429 / 401。

错误响应统一结构：

```json
{
  "code": 1001,
  "msg": "text is empty",
  "data": null
}
```

## 6. 版本与兼容

- 契约版本随服务能力升级；规则版本单独由 `rules/ecommerce_rules.json` 的 `rule_version` 标识（当前 `v1.6`）。
- `v0.4.1` 只调整 Docker 部署与 MCP 监听参数，REST 请求/响应字段不变，可直接替换 `v0.4.0`。
- `hit_rules[].scope` 为新增字段，旧字段保持不变，属于向后兼容变更。
- 新增 `options.industry` / `options.platform` 为可选参数，不传时行为与旧版一致（`general` + `douyin`）。
- 删除字段、改名字段或改变默认语义，必须升级 `/api/v1` 路径版本号。
