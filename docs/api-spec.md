# 电商直播话术合规校验服务 · 接口契约 v0.1.1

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
    "return_suggestion": true
  }
}
```

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| text | string | 是 | 待检测文本，建议 ≤ 5000 字符 |
| options.return_suggestion | bool | 否 | 是否返回改写建议，默认 `true` |

## 2. 响应规范

```json
{
  "code": 0,
  "msg": "success",
  "data": {
    "risk_level": "high",
    "is_compliant": false,
    "hit_count": 3,
    "hit_rules": [
      {
        "type": "false_efficacy",
        "name": "虚假功效宣传",
        "risk_level": "high",
        "keyword": "根治",
        "position": [6, 8],
        "description": "普通化妆品宣称医疗功效，违反广告法",
        "legal_basis": "《广告法》第二十八条"
      },
      {
        "type": "absolute_term",
        "name": "绝对化用语违规",
        "risk_level": "high",
        "keyword": "全网最低价",
        "position": [11, 16],
        "description": "使用无依据绝对化价格表述",
        "legal_basis": "《广告法》第九条"
      },
      {
        "type": "false_certification",
        "name": "资质引证违规",
        "risk_level": "medium",
        "keyword": "央视推荐",
        "position": [17, 21],
        "description": "无依据引用权威媒体背书",
        "legal_basis": "《广告法》第十一条"
      }
    ],
    "suggestion": "1. 删除「根治」等功效承诺，普通商品不得宣称医疗效果；2. 删除「全网最低价」或改为可举证的客观描述；3. 删除「央视推荐」，或补充对应授权、认证证明文件"
  }
}
```

字段约定：

- `keyword`：命中的规则词（取自 `rules/ecommerce_rules.json` 的 `keywords`），不是扩展后的整句片段。
- `position`：`[start, end]`，0 起始、左闭右开，按 Unicode 字符计，不是字节。
- `hit_rules`：按 `position[0]` 升序排列；采用最长匹配，重叠片段只保留最长的一条。
- `risk_level` 取值：`high` / `medium` / `low` / `none`；取所有命中项的最高级，无命中为 `none`。
- `is_compliant`：无 `high`、`medium` 命中时为 `true`；仅有 `low` 命中时仍为 `true`，由业务方自行决定是否放行。
- `hit_count`：命中条数，按出现位置计数（同一关键词出现两次计 2）。
- `suggestion`：按关键词去重生成；`options.return_suggestion=false` 时返回空字符串 `""`。

## 3. 错误码约定

| code | HTTP | 说明 |
|---|---|---|
| 0 | 200 | 检测成功 |
| 1001 | 200 | 文本为空或超出长度限制 |
| 1002 | 200 | 请求参数格式错误 |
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

## 4. 版本与兼容

- 契约版本随 `rules/ecommerce_rules.json` 的 `rule_version` 同步升级。
- 新增字段视为向后兼容；删除或改名字段必须升级 `/api/v1` 路径版本号。
