# 电商直播话术合规校验服务

> 面向智能体与自动化营销流程的前置风险预审工具，覆盖《广告法》及主流电商平台直播违规规则，识别营销话术风险点，输出结构化结果。提供 REST 与 MCP 两种接入方式，可无缝接入直播脚本生成、客服自动回复、短视频文案等自动化链路。

## 核心检测维度

规则库 v1.6，24 个规则组、371 个词条、34 条正则，全部对应现行法规与平台公开规则：

1. **绝对化与极限表述**：绝对化用语、泛化最高级，依据《广告法》第九条
2. **虚假与承诺类**：虚假/误导宣传、升值/投资承诺、速效/时效断言，依据《广告法》第二十八条等
3. **医疗与迷信功效**：医疗/功效宣称、迷信/伪科学功效，依据《广告法》第十七条、第九条
4. **站外导流与违规交易**：抖音、快手、视频号、淘宝四平台独立词表
5. **诱导互动与低价叫卖**：点赞抽奖、评论扣 1、家人们/全网最低等
6. **价格与资质举证**：原价/划线价需真实记录，认证/专利/专家推荐需可出示证明
7. **行业专项**：翡翠（升值捡漏、夸饰品相、术语提示）、化妆品（医疗作用、速效安全、贬低同类）、食品（疾病治疗、安全断言、医疗代言）

支持按 `industry`（general / jadeite / cosmetics / food）与 `platform`（douyin / kuaishou / shipinhao / taobao）加载对应规则。

## 公开评测基准

规则层 95 条用例随仓库提供，可一键复跑：

| 指标 | 结果 |
|---|---|
| 整体通过率 | 100.0%（95/95） |
| 高危样本检出率 | 100.0%（51/51） |
| 干净样本误报率 | 0.0%（0/35） |
| expect_any 覆盖 | 32/32 |

- 用例构成：良性 40 条（含合规对照、英文良性、序数消歧）、对抗 55 条（绝对化、医疗功效、站改导流、变体绕过、行业专项）
- 另附 14 条语义暗示与 20 条红队用例，属 LLM 语义层范围，规则层不纳入通过率
- 复跑：`python scripts/evaluate.py --out reports/BENCHMARK.md`
- 以上为仓库内自建规则层用例的结果，不等同于第三方独立评测；语义暗示与多语种不在规则层能力范围内

## 项目结构

```
ecommerce-compliance-mcp/
├── app/
│   ├── main.py               # FastAPI 入口，单条/批量/规则接口与中间件
│   ├── metrics.py            # 进程内请求/检测计数，供 /metrics 暴露
│   ├── mcp_server.py         # MCP 入口，stdio / streamable-http
│   ├── service.py            # REST 与 MCP 共用的校验与结果组装
│   ├── engine.py             # 规则加载、归一化匹配、正则与区间去重
│   ├── normalize.py          # 全半角/繁体/插字/emoji 归一化
│   ├── ratelimit.py          # 单实例滑动窗口限流
│   └── schemas.py            # 请求模型
├── rules/
│   └── ecommerce_rules.json  # 规则库 v1.6（24 类 / 371 词 / 34 正则）
├── evals/
│   └── cases/                # 95 条规则层用例 + 语义/红队用例
├── scripts/
│   ├── build_rules.py        # 从规则源生成合并规则库
│   ├── evaluate.py           # 规则层评测，生成 reports/BENCHMARK.md
│   ├── docker_smoke.py       # 构建 api/mcp 镜像并跑容器验收
│   ├── wsl-docker-up.ps1     # WSL Docker 启动并保活，支持 -Prod
│   ├── install-autostart.ps1 # 写入 HKCU Run 登录自启，支持 -Remove
│   └── backup.ps1            # 备份 compose、规则、部署配置与文档
├── reports/
│   └── BENCHMARK.md          # 最新评测结果
├── docs/
│   ├── api-spec.md           # REST 接口契约
│   ├── mcp.md                # MCP 接入说明
│   └── docker.md             # Docker 构建、运行与排错
├── deploy/
│   ├── README.md             # 生产部署手册（systemd + Caddy）
│   ├── Caddyfile
│   ├── ecommerce-compliance.service
│   └── ecommerce-compliance.env.example
├── tests/                    # 引擎 + 接口 + MCP 自动化用例
├── Dockerfile                # api / mcp 双 target
├── docker-compose.yml
├── .env.example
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
- 指标：<http://127.0.0.1:8000/metrics>（设置 `API_KEY` 后需带 `X-API-Key`）
- 跑测试：`python -m pytest`
- 跑规则层评测：`python scripts/evaluate.py --out reports/BENCHMARK.md`

## MCP 接入

服务内置 MCP 服务器，可直接挂到 Claude Desktop、Cursor 等支持 MCP 的客户端：

```bash
pip install -r requirements-mcp.txt
python -m app.mcp_server
```

提供 `check_compliance`、`check_compliance_batch`、`list_compliance_rules` 三个工具，均支持 `industry` 与 `platform` 参数，默认 stdio。客户端配置、返回示例与 HTTP 传输说明见 [`docs/mcp.md`](docs/mcp.md)。

## Docker 部署

```bash
cp .env.example .env          # 填写 API_KEY；本机调试可留空
docker compose up -d --build
docker compose ps
curl http://127.0.0.1:8000/healthz
```

需要 MCP streamable-http 时加 `--profile mcp`：

```bash
docker compose --profile mcp up -d --build
```

镜像分 `api` / `mcp` 两个 target，均以非 root 用户运行；端口只绑定 `127.0.0.1`，公网入口由 Nginx/Caddy 负责。Docker daemon 可用时，执行 `python scripts/docker_smoke.py` 可完成构建、启动、鉴权、检测与 MCP 端口的一键验收。完整说明见 [`docs/docker.md`](docs/docker.md)，服务器部署步骤见 [`deploy/README.md`](deploy/README.md)。

需要 Caddy 直接接管 TLS 时，用生产入口文件：

```bash
cp .env.example .env          # 填 API_KEY、MCP_TOKEN、API_DOMAIN、MCP_DOMAIN
docker compose -f docker-compose.prod.yml up -d --build
```

这个文件只发布 Caddy 的 80/443，API 与 MCP 不暴露宿主端口；配置在 `deploy/Caddyfile.docker`。MCP 请求需带 `Authorization: Bearer <MCP_TOKEN>`。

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
- 可选参数：`options.industry`（默认 `general`）、`options.platform`（默认 `douyin`）

### 请求示例

```bash
curl -X POST https://你的域名/api/v1/ecommerce/compliance/check \
  -H "Content-Type: application/json" \
  -H "X-API-Key: 你的key" \
  -d '{"text": "这款产品全网最低价，七天根治问题", "options": {"industry": "cosmetics", "platform": "douyin"}}'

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

❌ 不适用：专业法律合规判定、药品/医疗器械专项审查、多语种检测；保健食品只覆盖规则层明确违规话术，不判断备案范围

## 更新日志

- v0.4.1 2026-12-08：Docker 拆成 `api` / `mcp` 双 target，补非 root、只读文件系统、健康检查、MCP 端口映射与一键冒烟脚本；修正 `MCP_HOST` / `MCP_PORT` 未生效的问题；REST 启动加反向代理头信任，限流按真实客户端 IP
- v0.4.0 2026-12-08：规则库升级到 v1.6（24 类 / 371 词 / 34 正则），新增全半角与插字归一化、正则匹配、「第一」序数消歧、行业与平台规则过滤；随仓库提供 95 条评测集，规则层 95/95、误报 0/35
- v0.3.0 2026-12-08：新增 MCP 服务器（stdio / streamable-http），提供单条检测、批量检测、规则查询三个工具；抽取 REST 与 MCP 共用的服务层
- v0.2.0 2026-12-08：新增批量检测接口（≤50 条/次，含汇总统计）与规则查询接口；`/healthz` 增加 `service_version`
- v0.1.1 2026-12-08：落地 FastAPI 服务与 Docker 构建文件；规则库把单字「最」「第一」收敛为词组匹配（5 类 / 60 词），避免「最近」「第一步」误报；新增鉴权（1004）与限流（1003）
- v0.1 2026-12-08：初始版本，5 大类基础电商营销违规规则库与接口契约

## 授权说明

- 数据集样本仅供研究参考，商用需获取授权
- 个人非商用调用免费，企业商用按调用量阶梯计费
