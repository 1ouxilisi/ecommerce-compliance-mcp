# MCP 接入说明

服务同时提供 MCP（Model Context Protocol）接口，默认走 stdio，适合接入 Claude Desktop、Cursor、各类支持 MCP 的智能体框架。

## 安装与启动

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-mcp.txt

# 从仓库根目录启动（stdio）
python -m app.mcp_server
```

MCP 进程复用与 REST 相同的规则库（v1.6，24 类）和检测逻辑，默认读取 `rules/ecommerce_rules.json`，可用 `RULES_PATH` 指向其他规则文件。

## 客户端配置

以 Claude Desktop 一类支持 `command` / `args` / `env` 的客户端为例：

```json
{
  "mcpServers": {
    "ecommerce-compliance": {
      "command": "/opt/ecommerce-compliance-mcp/.venv/bin/python",
      "args": ["-m", "app.mcp_server"],
      "env": {
        "PYTHONPATH": "/opt/ecommerce-compliance-mcp",
        "RULES_PATH": "/opt/ecommerce-compliance-mcp/rules/ecommerce_rules.json"
      }
    }
  }
}
```

Windows 把 `command` 换成 `C:\\path\\to\\.venv\\Scripts\\python.exe`，`PYTHONPATH` 与 `RULES_PATH` 换成对应绝对路径。

## 工具列表

| 工具 | 参数 | 说明 |
|---|---|---|
| `check_compliance` | `text`、`return_suggestion`、`industry`、`platform` | 单条检测，返回风险等级、命中词、位置与建议 |
| `check_compliance_batch` | `texts`、`return_suggestion`、`industry`、`platform` | 批量检测，单次最多 50 条，返回逐条结果与汇总 |
| `list_compliance_rules` | 无 | 查询规则版本、类目、法规依据与词条/正则数量 |

`industry` 可选 `general` / `jadeite` / `cosmetics` / `food`，`platform` 可选 `douyin` / `kuaishou` / `shipinhao` / `taobao`，默认 `general` + `douyin`。

### check_compliance 返回示例

```json
{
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
}
```

字段语义与 REST 接口一致，详见 [`api-spec.md`](api-spec.md)。

## 限制

- 单条文本上限 5000 字（`MAX_TEXT_LENGTH`），批量上限 50 条（`MAX_BATCH_SIZE`）。
- 输入为空或超长时工具返回 `isError: true`，错误信息包含具体下标。
- 检测是确定性关键词与正则匹配，不调用大模型；不覆盖隐晦语义擦边、谐音暗示与多语种。
- 规则层基准：95 条用例 95/95、误报 0/35，可用 `python scripts/evaluate.py` 复跑。

## HTTP 传输（可选）

```bash
MCP_TRANSPORT=streamable-http MCP_HOST=127.0.0.1 MCP_PORT=8001 python -m app.mcp_server
```

默认端点为 `http://127.0.0.1:8001/mcp`。该模式本身没有内置鉴权，只建议绑定回环地址；如果走 `docker-compose.prod.yml`，Caddy 网关会校验 `Authorization: Bearer $MCP_TOKEN`，客户端必须带这个请求头。

`MCP_HOST` / `MCP_PORT` 由 `app/mcp_server.py` 显式读取并覆盖 FastMCP 设置，因此不要求调用方再设置 `FASTMCP_*`。如果反代使用域名访问，需要额外配置 FastMCP 的 `transport_security` 允许该 Host，否则会被 DNS rebinding 保护拒绝。

Docker 方式：

```bash
docker compose --profile mcp up -d --build
# 端点：http://127.0.0.1:8001/mcp
```

生产入口：

```bash
docker compose -f docker-compose.prod.yml up -d --build
# 端点：https://你的 MCP 域名/mcp
# 请求头：Authorization: Bearer <MCP_TOKEN>
```

`MCP_TOKEN` 在 `.env` 中配置；Caddy 对缺失或错误的 Bearer Token 直接返回 401，不会转发到 MCP 容器。
