# 交付实施包 · 电商直播话术合规校验服务

一份可以直接交给客户的实施包：30 分钟部署、交付物清单、验收标准、培训手册。

## 1. 30 分钟部署（单机 Docker）

```bash
git clone https://github.com/1ouxilisi/ecommerce-compliance-mcp.git
cd ecommerce-compliance-mcp
cp .env.example .env            # 填 API_KEY（本机调试可留空）
docker compose up -d --build
curl http://127.0.0.1:8000/healthz
```

- 接口文档：`http://127.0.0.1:8000/docs`
- 需要 MCP streamable-http：`docker compose --profile mcp up -d --build`
- 生产（Caddy 直接接管 TLS，只发布 80/443）：

```bash
cp .env.example .env            # API_KEY / API_KEYS_FILE、MCP_TOKEN、API_DOMAIN、MCP_DOMAIN
docker compose -f docker-compose.prod.yml up -d --build
```

- 服务器（systemd + Caddy）步骤见 `deploy/README.md`；Docker 构建 / 排错见 `docs/docker.md`。

## 2. 交付物清单

| 类别 | 位置 |
|---|---|
| 规则库 v1.7（24 组 / 385 词条 / 34 正则） | `rules/ecommerce_rules.json` |
| REST 服务（FastAPI，自带 /docs） | `app/main.py`、`docs/api-spec.md` |
| MCP 服务器（stdio / streamable-http，3 个工具） | `app/mcp_server.py`、`docs/mcp.md` |
| 容器与生产栈 | `Dockerfile`、`docker-compose.yml`、`docker-compose.prod.yml`、`deploy/` |
| 评测集与报告（95 条规则层用例） | `evals/cases/`、`reports/BENCHMARK.md` |
| 验收脚本 | `scripts/evaluate.py`、`scripts/docker_smoke.py`、`scripts/prod_smoke.py`、`scripts/load_test.py`、`scripts/verify_audit_bundle.py` |
| 自动化测试 | `tests/`（534 passed，2026-12-30 单机 v0.32.0） |
| 审计与证据链 | 哈希链 / Ed25519 签名 / 离线证据包导出（`docs/api-spec.md`） |

## 3. 验收标准（每条都能自己复跑）

| 验收项 | 命令 | 通过线（2026-12-30 单机 v0.32.0 实测） |
|---|---|---|
| 全量测试 | `python -m pytest` | 534 passed |
| 规则层评测 | `python scripts/evaluate.py --out reports/BENCHMARK.md` | 95/95；高危 51/51；干净样本误报 0/35；expect_any 32/32 |
| 容器冒烟 | `python scripts/docker_smoke.py` | 构建 / 启动 / 鉴权 / 检测 / MCP 端口全部通过 |
| 生产 TLS 冒烟 | `python scripts/prod_smoke.py` | 31/31 |
| 外部见证实机验收 | 见 `reports/` 与 `docs/` | 17/17 |
| 负载 | `python scripts/load_test.py` | 500 请求 / 并发 20：0 失败，p95 275.019ms，80.92 req/s |

> 规则层结果来自仓库内自建的 95 条用例，不等同于第三方独立评测；语义暗示与多语种不在规则层范围内。

## 4. 培训手册（1 小时，给客户的运营 + IT）

**0–10 分钟 · 它是什么、不做什么**
- 做什么：直播口播脚本、短视频文案、商品详情、客服自动回复、Agent 营销内容的前置合规预审。
- 不做什么：专业法律合规判定、药品 / 医疗器械专项审查、多语种检测（见 README「适用边界」）。

**10–25 分钟 · 怎么调**

```bash
curl -X POST https://<域名>/api/v1/ecommerce/compliance/check \
  -H "Content-Type: application/json" \
  -H "X-API-Key: <key>" \
  -d '{"text": "这款产品全网最低价，七天根治问题", "options": {"industry": "cosmetics", "platform": "douyin"}}'
```

- 行业：`general` / `jadeite` / `cosmetics` / `food`；平台：`douyin` / `kuaishou` / `shipinhao` / `taobao`
- 批量：`/api/v1/ecommerce/compliance/check/batch`（单次 ≤ 50 条）

**25–35 分钟 · 结果怎么读** — 字段见 `docs/api-spec.md`；`risk_level` 分档交给运营，不直接当法律结论。

**35–45 分钟 · MCP 怎么接** — `python -m app.mcp_server` → 在 Claude Desktop / Cursor 里配三个工具：`check_compliance`、`check_compliance_batch`、`list_compliance_rules`（详见 `docs/mcp.md`）。

**45–55 分钟 · 怎么加词 / 改规则** — 改 `rules/ecommerce_rules.json` → `python scripts/build_rules.py` → `python scripts/evaluate.py` 回归 → `python -m pytest`。

**55–60 分钟 · 出问题看哪** — `/healthz`、`/readyz`、`/metrics`；Docker 排错看 `docs/docker.md`；生产部署看 `deploy/README.md`。

## 5. 交付后

- 默认含 1 个月排错期（范围提前约定）。
- 不做「过审 / 合规 / 准确率 100%」的承诺，只交付风险提示、改写建议与可复核的分项结论。
