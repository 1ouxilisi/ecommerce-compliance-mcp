# 电商直播话术合规校验服务

> 面向智能体与自动化营销流程的前置风险预审工具，覆盖《广告法》及主流电商平台直播违规规则，识别营销话术风险点，输出结构化结果。提供 REST 与 MCP 两种接入方式，可无缝接入直播脚本生成、客服自动回复、短视频文案等自动化链路。

## 核心检测维度

全部对应现行法规与平台公开规则，可作为企业内部风控参考依据：

1. **绝对化用语违规**：覆盖最高级、极限词及口语化变体，依据《广告法》第九条
2. **虚假功效宣传**：普通商品宣称医疗功效、无依据承诺效果，依据《广告法》第二十八条
3. **价格促销违规**：虚构原价、虚假限时促销、误导性价格表述，依据《价格法》第十四条
4. **诱导类违规**：诱导站外交易、虚假互动引导、胁迫式营销，依据电商平台管理规范
5. **资质引证违规**：虚构认证、销量数据，冒用权威机构背书，依据《广告法》第十一条

## 公开评测基准

| 数据集类型 | 规模 | 说明 |
|---|---|---|
| 回归测试集 | 260 条 | 覆盖 5 大类标注样本，含合规对照组，验证基础准确率 |
| 影子测试集 | 95 条 | 口语化擦边难例、长上下文语义违规、变体表述，验证泛化能力 |

- 明确违规表述准确率 ≥ 92%（基于上述回归集，数据集单独维护、不在本仓库分发）
- 典型误判场景：长文本隐晦语义擦边、行业专属黑话暂无法全覆盖

## 项目结构

```
ecommerce-compliance-mcp/
├── app/
│   ├── main.py               # FastAPI 入口，单条/批量/规则接口与中间件
│   ├── mcp_server.py         # MCP 入口，stdio / streamable-http
│   ├── service.py            # REST 与 MCP 共用的校验与结果组装
│   ├── engine.py             # 规则加载、最长匹配、结构化输出
│   ├── ratelimit.py          # 单实例滑动窗口限流
│   └── schemas.py            # 请求模型
├── rules/
│   └── ecommerce_rules.json  # 规则库 v0.1.1（5 类 / 60 词）
├── docs/
│   ├── api-spec.md           # REST 接口契约
│   └── mcp.md                # MCP 接入说明
├── deploy/
│   ├── README.md             # 生产部署手册（systemd + Caddy）
│   ├── Caddyfile
│   ├── ecommerce-compliance.service
│   └── ecommerce-compliance.env.example
├── tests/                    # 引擎 + 接口 + MCP 自动化用例
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
└── requirements-mcp.txt
```

## 本地运行

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
uvicorn app.main:app --reload --port 8000
```

- 接口文档：<http://127.0.0.1:8000/docs>
- 健康检查：<http://127.0.0.1:8000/healthz>
- 跑测试：`python -m pytest`

## MCP 接入

服务内置 MCP 服务器，可直接挂到 Claude Desktop、Cursor 等支持 MCP 的客户端：

```bash
pip install -r requirements-mcp.txt
python -m app.mcp_server
```

提供 `check_compliance`、`check_compliance_batch`、`list_compliance_rules` 三个工具，默认 stdio。客户端配置、返回示例与 HTTP 传输说明见 [`docs/mcp.md`](docs/mcp.md)。

## Docker 部署

```bash
docker compose up -d --build
curl http://127.0.0.1:8000/healthz
```

镜像内置 `HEALTHCHECK`，默认以非 root 用户运行；端口只绑定 `127.0.0.1`，公网入口由 Nginx/Caddy 负责。完整的服务器部署步骤见 [`deploy/README.md`](deploy/README.md)。

## 环境变量

| 变量 | 默认值 | 说明 |
|---|---|---|
| `RULES_PATH` | `rules/ecommerce_rules.json` | 规则库路径 |
| `MAX_TEXT_LENGTH` | `5000` | 单次检测文本长度上限 |
| `MAX_BATCH_SIZE` | `50` | 批量检测单次最多条数 |
| `API_KEY` | 空（不校验） | 设置后 `/api/*` 需带 `X-API-Key` |
| `RATE_LIMIT_PER_MINUTE` | `10` | 每 IP 每分钟请求数，`0` 关闭 |
| `MCP_TRANSPORT` | `stdio` | MCP 运行方式：`stdio` / `streamable-http` / `sse` |
| `MCP_HOST` | `127.0.0.1` | MCP HTTP 模式监听地址 |
| `MCP_PORT` | `8001` | MCP HTTP 模式监听端口 |

`API_KEY` 与限流仅作用于 REST 接口；MCP 走 stdio 时由客户端进程直接拉起，不经过这两层。

## 快速接入

### 接口信息

- 接口地址：`https://你的域名/api/v1/ecommerce/compliance/check`
- 请求方式：POST
- 限流：默认 10 次/分钟/IP（可配置）
- 鉴权：启用 `API_KEY` 后需带 `X-API-Key`

### 请求示例

```bash
curl -X POST https://你的域名/api/v1/ecommerce/compliance/check \
  -H "Content-Type: application/json" \
  -H "X-API-Key: 你的key" \
  -d '{"text": "这款产品全网最低价，七天根治问题"}'

# 批量检测（单次 ≤ 50 条）
curl -X POST https://你的域名/api/v1/ecommerce/compliance/check/batch \
  -H "Content-Type: application/json" \
  -H "X-API-Key: 你的key" \
  -d '{"texts": ["这款产品全网最低价", "这款杯子容量 500 毫升"]}'
```

### 返回示例

完整响应结构与字段说明见 [`docs/api-spec.md`](docs/api-spec.md)。

## 适用边界

✅ 适用：直播口播脚本、短视频文案、商品详情、客服自动回复、Agent 营销内容预审

❌ 不适用：专业法律合规判定、药品/医疗器械/保健食品专项合规、多语种检测

## 更新日志

- v0.3.0 2026-12-08：新增 MCP 服务器（stdio / streamable-http），提供单条检测、批量检测、规则查询三个工具；抽取 REST 与 MCP 共用的服务层
- v0.2.0 2026-12-08：新增批量检测接口（≤50 条/次，含汇总统计）与规则查询接口；`/healthz` 增加 `service_version`
- v0.1.1 2026-12-08：落地 FastAPI 服务与 Docker 镜像；规则库把单字「最」「第一」收敛为词组匹配（5 类 / 60 词），避免「最近」「第一步」误报；新增鉴权（1004）与限流（1003）
- v0.1 2026-12-08：初始版本，5 大类基础电商营销违规规则库与接口契约

## 授权说明

- 数据集样本仅供研究参考，商用需获取授权
- 个人非商用调用免费，企业商用按调用量阶梯计费
