# 电商直播话术合规校验服务（ecommerce-compliance-mcp）

[![CI](https://github.com/1ouxilisi/ecommerce-compliance-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/1ouxilisi/ecommerce-compliance-mcp/actions/workflows/ci.yml)

> 面向智能体与自动化营销流程的前置合规预检网关：用确定性规则识别直播话术风险，提供 REST 与 MCP 两种接入方式，输出可解释的结构化结果；检测层不调用大模型。

- 📦 **交付实施包**（30 分钟部署 / 验收标准 / 培训手册）：[DELIVERY.md](DELIVERY.md)
- 📄 **一页 Case Study**（v0.5.62 冻结展示版；其中 317 passed 是冻结时数字，当前 v0.32.0 验收数字见本页）：[中文](CASE-STUDY.md) · [English](CASE-STUDY.en.md) · [网页版](https://1ouxilisi.github.io/case-study-ecommerce.html)
- 🧾 **当前版本**：`v0.32.0`，变更摘要见 [RELEASE_NOTES.md](RELEASE_NOTES.md)
- 🧪 **外部验证**：见 [docs/EXTERNAL_VALIDATION.md](docs/EXTERNAL_VALIDATION.md) · 公开征集 [#1](https://github.com/1ouxilisi/ecommerce-compliance-mcp/issues/1)

---

## 5 分钟跑通

### 路径 A：本地 Python（最快，约 1 分钟）

```bash
git clone https://github.com/1ouxilisi/ecommerce-compliance-mcp.git
cd ecommerce-compliance-mcp
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt

# 1) 规则层评测：95 条用例
python scripts/evaluate.py --out reports/BENCHMARK.md
# 期望：total=95 passed=95 pass_rate=1.000 / high=51/51 clean_fp=0/35 / expect_any=32/32

# 2) 规则与评测快速测试
python -m pytest -q tests/test_engine.py tests/test_benchmark.py
# 期望：18 passed
```

启动服务并调用：

```bash
uvicorn app.main:app --reload --port 8000
# 另开终端：
curl -s http://127.0.0.1:8000/healthz
curl -s -X POST http://127.0.0.1:8000/api/v1/ecommerce/compliance/check \
  -H "Content-Type: application/json" \
  -d '{"text":"这款产品全网最低价，七天根治问题","options":{"industry":"cosmetics","platform":"douyin"}}'
```

接口文档：<http://127.0.0.1:8000/docs>；健康检查：<http://127.0.0.1:8000/healthz>；指标：<http://127.0.0.1:8000/metrics>。

### 路径 B：Docker 单机（约 3–5 分钟，取决于构建缓存）

```bash
cp .env.example .env               # 填 API_KEY；本机调试可留空
docker compose up -d --build
docker compose ps
curl http://127.0.0.1:8000/healthz
```

需要 MCP streamable-http：`docker compose --profile mcp up -d --build`。容器验收（需要 Docker daemon）：`python scripts/docker_smoke.py`。

---

## 它解决什么问题

直播电商话术在发布或自动发送前，需要快速识别绝对化表述、虚假承诺、医疗功效、站外导流、诱导互动、价格与资质举证等风险。仅返回一个“合规 / 不合规”标签不够，实际落地还要回答：

1. **怎么接入自动化流程**：直接 HTTP 调用与 Agent / MCP 工具链调用，结果一致；
2. **怎么解释命中**：每条命中可回溯到规则组、依据、严重级别与原文位置；
3. **怎么证明审计记录未被删改或回滚**：哈希链、Ed25519 签名、锚点、外部见证、透明日志与失败关闭状态机。

### 核心能力

- 规则库 v1.7：**24 组 / 385 词条 / 34 正则**，覆盖绝对化与极限表述、虚假与承诺类、医疗与迷信功效、站外导流与违规交易、诱导互动与低价叫卖、价格与资质举证、行业专项（翡翠 / 化妆品 / 食品）。
- 支持 `industry`（`general / jadeite / cosmetics / food`）与 `platform`（`douyin / kuaishou / shipinhao / taobao`）规则过滤。
- REST：单条检测、批量检测（≤ 50 条 / 次）、规则查询、审计查询 / 导出 / 验链。
- MCP：`check_compliance`、`check_compliance_batch`、`list_compliance_rules`，支持 stdio 与 Streamable HTTP。
- 生产运行层：多租户 `X-API-Key` 鉴权与限流、审计失败关闭、启动期完整性预检、`/readyz`、`/metrics`、结构化访问日志。
- 审计与证据链：JSONL 哈希链、HMAC / Ed25519、锚点与锚点历史、归档保留策略、外部见证与检查点、离线证据包校验。

---

## 架构

```mermaid
flowchart LR
  Client[REST Client / Agent] --> API[FastAPI app/main.py]
  MCPClient[MCP Client<br/>stdio / streamable-http] --> MCP[app/mcp_server.py]
  API --> Service[app/service.py<br/>统一校验与结果组装]
  MCP --> Service
  Service --> Engine[app/engine.py<br/>归一化 + 词条/正则匹配]
  Engine --> Rules[rules/ecommerce_rules.json<br/>v1.7 · 24 组 / 385 词 / 34 正则]
  API --> Auth[app/auth.py<br/>API Key / 租户 / 限流]
  MCP --> Auth
  API --> Audit[app/audit.py<br/>哈希链 / Ed25519 / 锚点 / 导出]
  API --> Obs[/healthz · /readyz · /metrics/]
  Audit --> Evidence[scripts/verify_audit_bundle.py<br/>离线证据链校验]
```

更多架构与工程细节见 [CASE-STUDY.md](CASE-STUDY.md)；REST 契约见 [docs/api-spec.md](docs/api-spec.md)，MCP 接入见 [docs/mcp.md](docs/mcp.md)。

---

## 当前可复跑证据（v0.32.0，2026-12-30 单机）

| 验收项 | 命令 | 实测结果 |
|---|---|---|
| 全量测试 | `python -m pytest` | 534 passed（Windows 261.99s / Linux 140.72s） |
| 规则层评测 | `python scripts/evaluate.py --out reports/BENCHMARK.md` | 95/95；高危 51/51；干净样本误报 0/35；expect_any 32/32 |
| 生产 TLS 冒烟 | `python scripts/prod_smoke.py` | 31/31 |
| 负载测试 | `python scripts/load_test.py` | 500 请求 / 并发 20：0 失败，p95 275.019ms，80.92 req/s |
| 容器与生产栈 | `python scripts/docker_smoke.py` | API / MCP 镜像构建与冒烟通过；生产栈 API / MCP / Caddy 健康 |
| 外部见证实机验收 | 见 `reports/` 与 `docs/` | 17/17 |

> 说明：95 条规则评测是仓库内自建基准，不等同于第三方独立评测；结果只代表规则层，不包含 LLM 语义层、多语种或真实业务流量。完整数据见 [reports/BENCHMARK.md](reports/BENCHMARK.md) 与 [DELIVERY.md](DELIVERY.md)。

---

## REST 快速接入

```bash
curl -X POST https://<你的域名>/api/v1/ecommerce/compliance/check \
  -H "Content-Type: application/json" \
  -H "X-API-Key: <key>" \
  -d '{"text":"这款产品全网最低价，七天根治问题","options":{"industry":"cosmetics","platform":"douyin"}}'

# 批量检测（单次 ≤ 50 条）
curl -X POST https://<你的域名>/api/v1/ecommerce/compliance/check/batch \
  -H "Content-Type: application/json" \
  -H "X-API-Key: <key>" \
  -d '{"texts":["这款产品全网最低价","这款杯子容量 500 毫升"]}'
```

- 鉴权：启用 `API_KEY` / `API_KEYS` 后需带 `X-API-Key`；租户配额与审计数据按 key 隔离；`API_KEYS_FILE` 支持原子热重载。
- 限流：默认 10 次 / 分钟 / 租户，可配置为共享 SQLite 滑动窗口。
- 返回结构：命中规则、严重级别、依据与位置，详见 [docs/api-spec.md](docs/api-spec.md)。

## MCP 接入

```bash
pip install -r requirements-mcp.txt
python -m app.mcp_server                 # 默认 stdio
MCP_TRANSPORT=streamable-http python -m app.mcp_server
```

提供 `check_compliance`、`check_compliance_batch`、`list_compliance_rules` 三个工具，均支持 `industry` 与 `platform` 参数。客户端配置与 HTTP 传输说明见 [docs/mcp.md](docs/mcp.md)。

## Docker 与生产部署

```bash
# 单机
docker compose up -d --build

# 生产（Caddy 直接接管 TLS，只发布 80/443；API/MCP 不暴露宿主端口）
cp .env.example .env               # 填 API_KEY / API_KEYS_FILE、MCP_TOKEN、API_DOMAIN、MCP_DOMAIN
docker compose -f docker-compose.prod.yml up -d --build
```

服务器（systemd + Caddy）步骤见 [deploy/README.md](deploy/README.md)；Docker 构建与排错见 [docs/docker.md](docs/docker.md)；环境变量全表以 [.env.example](.env.example) 为准。

---

## 适用边界

✅ 适用：直播口播脚本、短视频文案、商品详情、客服自动回复、Agent 营销内容预审。

❌ 不适用：专业法律合规判定、药品 / 医疗器械专项审查、多语种检测；保健食品只覆盖规则层明确违规话术，不判断备案范围。

**不声称**：规则命中只作前置风险提示，不构成法律意见，也不承诺“过审 / 合规 / 准确率 100%”。

---

## 文档地图

- 交付与验收：[DELIVERY.md](DELIVERY.md) · [CASE-STUDY.md](CASE-STUDY.md) · [CASE-STUDY.en.md](CASE-STUDY.en.md)
- 接口与接入：[docs/api-spec.md](docs/api-spec.md) · [docs/mcp.md](docs/mcp.md)
- 部署与运行：[deploy/README.md](deploy/README.md) · [docs/docker.md](docs/docker.md) · [.env.example](.env.example)
- 评测与证据：[reports/BENCHMARK.md](reports/BENCHMARK.md) · [RELEASE_NOTES.md](RELEASE_NOTES.md)
- 外部验证：[docs/EXTERNAL_VALIDATION.md](docs/EXTERNAL_VALIDATION.md) · [Issue #1](https://github.com/1ouxilisi/ecommerce-compliance-mcp/issues/1)
- 完整历史变更：当前 README 在 v0.32.0 之前包含全部逐版本记录，保留在 [旧 README（commit `ebf370d`）](https://github.com/1ouxilisi/ecommerce-compliance-mcp/blob/ebf370dcf8235ea1d773bdb34f955832ca640d78/README.md)；本次只做文档收敛，不改代码与规则。

## 授权说明

- 数据集样本仅供研究参考，商用需获取授权
- 个人非商用调用免费，企业商用按调用量阶梯计费
