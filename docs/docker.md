# Docker 部署与验证

本仓库用一个 `Dockerfile` 的 `api` / `mcp` 两个 target 生成两种镜像：REST API 与 MCP streamable-http。两者共用同一份 `app/` 与 `rules/`，区别只在启动命令和是否安装 `mcp` 依赖。

## 1. 前置条件

- Docker Engine 24+ 或 Docker Desktop 4.x（Linux containers 模式）
- 仓库根目录执行，已安装 Docker Compose v2
- 8000 / 8001 未被占用

Windows 上如果 `docker info` 报 `Docker Desktop is unable to start`，先以管理员身份启动 Docker Desktop，等托盘图标变为 running 再执行下面的命令。

### 1.1 Docker Desktop 服务起不来时：改用 WSL2 Engine

如果 `com.docker.service` 是 `Stopped`，且 `Start-Service com.docker.service` 报 `Cannot open 'com.docker.service' service`，说明当前 Windows 会话没有服务控制权限，Docker Desktop 的 Linux engine 不会启动。此时可以直接使用 WSL2 发行版里的 Docker Engine，镜像和容器都在 WSL 内，不依赖 Docker Desktop。

以 Ubuntu 24.04 为例：

```bash
sudo apt-get update
sudo apt-get install -y docker.io docker-compose-v2
sudo service docker start
docker info
```

构建并启动（在仓库根目录）：

```bash
docker build --target api -t ecommerce-compliance-mcp:0.4.1 .
docker build --target mcp -t ecommerce-compliance-mcp:0.4.1-mcp .
docker compose -f docker-compose.yml -f docker-compose.wsl.yml --profile mcp up -d
```

`docker-compose.wsl.yml` 只覆盖端口：API 发布到 `18000`，MCP 发布到 `18001`，避免和 Windows 本机已占用的 `8000/8001` 冲突。Windows 侧访问：

- API：`http://127.0.0.1:18000/healthz`
- MCP：`http://127.0.0.1:18001/mcp`

注意：WSL 里的镜像不会出现在 Docker Desktop 的镜像列表里，这是两个独立的 daemon。WSL 发行版没有活动会话时可能被回收，容器会随 Docker 服务停止；需要长期常驻时，保持一个 WSL 会话运行，或用 Windows 计划任务在登录后启动 Docker 与 compose。

### 1.2 Windows 侧启动与保活

仓库提供 `scripts/wsl-docker-up.ps1`：启动 WSL 里的 Docker、执行 compose，然后用一个前台 `sleep infinity` 保持 WSL 会话。手动运行：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\wsl-docker-up.ps1
# 启动 Caddy 生产入口（80/443）
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\wsl-docker-up.ps1 -Prod
```

脚本会一直占用一个 PowerShell 窗口；关闭窗口即停止保活，容器可能随 WSL 回收而停止。

启动文件夹策略会删除含 WSL/Docker 的快捷方式和脚本，计划任务又需要管理员权限。可以用当前用户的注册表启动项绕开这两个限制：

```powershell
# 登录后隐藏窗口启动 Caddy 生产栈
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\install-autostart.ps1 -Prod

# 查看/移除
Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -Name EcommerceComplianceMcp
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\install-autostart.ps1 -Remove
```

它写入 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`，只对当前用户生效，不需要管理员。已验证写入的完整命令能在当前会话启动并拉起生产栈；下次真实注销/登录后的行为还需要一次登录验证。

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

MCP 没有 API Key 鉴权，不要把它直接暴露到公网；需要远程接入时，放在带鉴权的反向代理后面，并配置 FastMCP 的 `transport_security` 允许域名。`docker-compose.prod.yml` 已经在 Caddy 层加了 `Authorization: Bearer <MCP_TOKEN>` 校验，直接使用该入口时不需要再额外加鉴权。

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

### 6.1 Docker Compose + Caddy 生产入口

如果不想在宿主机另装 Caddy，可以直接用 `docker-compose.prod.yml`：

```bash
cp .env.example .env
# 填 API_KEY、MCP_TOKEN、API_DOMAIN、MCP_DOMAIN
docker compose -f docker-compose.prod.yml up -d --build
docker compose -f docker-compose.prod.yml ps
```

这个文件只发布 Caddy 的 `80/443`，API 与 MCP 只在内部网络监听；Caddy 配置在 `deploy/Caddyfile.docker`，证书存在 `caddy_data` 卷。默认域名是 `api.localhost` / `mcp.localhost`，公网部署必须改成真实域名。MCP 请求需要 `Authorization: Bearer <MCP_TOKEN>`，否则 Caddy 返回 401。

### 6.2 Prometheus 指标

API 暴露 `/metrics`，输出请求数、检测数、5xx 数、运行时长和规则规模：

```bash
curl -H "X-API-Key: $API_KEY" http://127.0.0.1:18000/metrics
```

设置 `API_KEY` 后该端点同样受 `X-API-Key` 保护；生产入口可用 `https://api.localhost/metrics`（本地内部 CA 需 `-k`）。指标是单进程内存计数，重启归零，适合直接接 Prometheus 或轻量巡检脚本。

## 7. 常用运维

```bash
docker compose logs -f api          # API 日志
docker compose logs -f mcp          # MCP 日志
docker compose restart api          # 重启 API
docker compose down                 # 停止并删除容器
docker compose up -d --build        # 改了代码或规则后重建
```

规则库已打进镜像；更新 `rules/ecommerce_rules.json` 后必须重新构建镜像，容器内是只读文件系统，不能直接改运行中的规则。

### 7.1 配置备份

```powershell
# 默认备份 compose、Dockerfile、rules、deploy、docs、.env.example，保留最近 7 份
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\backup.ps1

# 连同真实 .env 一起备份；压缩包未加密，注意存放位置
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\backup.ps1 -IncludeSecrets
```

备份输出到 `backups/`，该目录已加入 `.gitignore`。恢复时解压覆盖对应文件，重新执行 `docker compose up -d --build` 即可；`.env` 中的密钥不会从 Git 历史恢复。

## 8. 排错

| 现象 | 处理 |
|---|---|
| `Cannot connect to the Docker daemon` | Windows 以管理员启动 Docker Desktop；Linux 检查 `systemctl status docker` |
| `port is already allocated` | 改 `docker-compose.yml` 左侧端口，或停掉占用 8000/8001 的进程 |
| 健康检查一直 unhealthy | `docker compose logs api`，确认规则文件存在且 JSON 可解析 |
| MCP 端口通但客户端握手失败 | 确认使用 `http://127.0.0.1:8001/mcp`，并检查客户端的 Host/Origin 是否被 FastMCP 安全策略拒绝 |
