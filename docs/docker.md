# Docker 部署与验证

本仓库用一个 `Dockerfile` 的 `api` / `mcp` 两个 target 生成两种镜像：REST API 与 MCP streamable-http。两者共用同一份 `app/` 与 `rules/`，区别只在启动命令和是否安装 `mcp` 依赖。

## 1. 前置条件

- Docker Engine 24+ 或 Docker Desktop 4.x（Linux containers 模式）
- 仓库根目录执行，已安装 Docker Compose v2
- 8000 / 8001 未被占用

Windows 上如果 `docker info` 报 `Docker Desktop is unable to start`，先以管理员身份启动 Docker Desktop，等托盘图标变为 running 再执行下面的命令。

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
{"status":"ok","service_version":"0.4.1","rule_version":"v1.6","groups":24,"keywords":371,"patterns":34}
```

带鉴权检测：

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/ecommerce/compliance/check \
  -H "Content-Type: application/json" \
  -H "X-API-Key: 你的key" \
  -d '{"text":"这款面霜七天根治皱纹，全网最低价","options":{"industry":"cosmetics","platform":"douyin"}}'
```

`API_KEY` 为空时不会校验 `X-API-Key`，只适合本机调试；映射端口固定为 `127.0.0.1`，不会直接暴露到公网。

## 3. 启动 MCP 服务

MCP 默认走 stdio，由客户端拉起进程；容器方式使用 streamable-http，只在回环地址监听：

```bash
docker compose --profile mcp up -d --build
docker compose ps
```

端点：`http://127.0.0.1:8001/mcp`。`MCP_HOST` / `MCP_PORT` 由服务自己读取，不依赖 FastMCP 的 `FASTMCP_*` 前缀。

MCP 没有 API Key 鉴权，不要把它直接暴露到公网；需要远程接入时，放在带鉴权的反向代理后面，并配置 FastMCP 的 `transport_security` 允许域名。

## 4. 镜像结构

| target | 基础内容 | 端口 | 用途 |
|---|---|---|---|
| `api` | `requirements.txt` + `app/` + `rules/` | 8000 | REST API |
| `mcp` | `api` 内容 + `requirements-mcp.txt` | 8001 | MCP streamable-http |

两个镜像都以非 root 用户 `app` 运行；`api` 镜像内置 `HEALTHCHECK`，`mcp` 镜像用 TCP 探活。

单独构建：

```bash
docker build --target api -t ecommerce-compliance-mcp:0.4.1 .
docker build --target mcp -t ecommerce-compliance-mcp:0.4.1-mcp .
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
4. 校验批量接口；
5. 构建并启动 `mcp` 镜像，确认 8001 端口监听；
6. 无论成功失败都删除临时容器。

只测 REST：`python scripts/docker_smoke.py --skip-mcp`。

## 6. 生产部署

推荐拓扑不变：`Caddy/Nginx :443 → 127.0.0.1:8000`。容器只绑定回环地址，公网入口由反向代理负责。

```bash
cp .env.example .env
# 写入 32 字节以上的 API_KEY
docker compose up -d --build
```

反向代理需转发 `X-Forwarded-For`；API 启动命令已带 `--proxy-headers --forwarded-allow-ips=*`，且容器端口只发布到宿主机 `127.0.0.1`，因此限流可以按真实客户端 IP 计数。完整的 Caddy、systemd、验收步骤见 [`deploy/README.md`](../deploy/README.md)。

## 7. 常用运维

```bash
docker compose logs -f api          # API 日志
docker compose logs -f mcp          # MCP 日志
docker compose restart api          # 重启 API
docker compose down                 # 停止并删除容器
docker compose up -d --build        # 改了代码或规则后重建
```

规则库已打进镜像；更新 `rules/ecommerce_rules.json` 后必须重新构建镜像，容器内是只读文件系统，不能直接改运行中的规则。

## 8. 排错

| 现象 | 处理 |
|---|---|
| `Cannot connect to the Docker daemon` | Windows 以管理员启动 Docker Desktop；Linux 检查 `systemctl status docker` |
| `port is already allocated` | 改 `docker-compose.yml` 左侧端口，或停掉占用 8000/8001 的进程 |
| 健康检查一直 unhealthy | `docker compose logs api`，确认规则文件存在且 JSON 可解析 |
| MCP 端口通但客户端握手失败 | 确认使用 `http://127.0.0.1:8001/mcp`，并检查客户端的 Host/Origin 是否被 FastMCP 安全策略拒绝 |
