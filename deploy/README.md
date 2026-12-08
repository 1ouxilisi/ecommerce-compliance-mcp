# 生产部署手册（Ubuntu 22.04 / 24.04）

目标拓扑：

```
客户端 → Caddy :443（自动 TLS） → 127.0.0.1:8000（uvicorn） → 规则引擎
```

服务只监听回环地址，8000 不对公网开放；对外只暴露 80/443。

## 0. 前置条件

- 一台 1C1G 以上的 Ubuntu 服务器，能 SSH 登录
- 一个域名，A 记录已指向服务器公网 IP
- 安全组/防火墙只放行 22、80、443

## 1. 上传代码并建运行用户

```bash
sudo useradd --system --create-home --home-dir /opt/ecommerce-compliance-mcp --shell /usr/sbin/nologin ecom
sudo chown -R ecom:ecom /opt/ecommerce-compliance-mcp
```

把仓库放到 `/opt/ecommerce-compliance-mcp`（`git clone` 或 `scp -r` 均可）。

## 2. 安装依赖

```bash
sudo apt update && sudo apt install -y python3-venv
cd /opt/ecommerce-compliance-mcp
sudo -u ecom python3 -m venv .venv
sudo -u ecom .venv/bin/pip install -r requirements.txt
```

## 3. 写环境变量

```bash
sudo cp deploy/ecommerce-compliance.env.example /etc/ecommerce-compliance.env
python3 -c "import secrets; print(secrets.token_hex(24))"   # 生成 API_KEY
sudo nano /etc/ecommerce-compliance.env                    # 粘贴上一步的 key
sudo chmod 600 /etc/ecommerce-compliance.env
```

`RATE_LIMIT_PER_MINUTE` 按需调整；`0` 表示关闭内置限流（不建议在公网关闭）。

## 4. 启动 systemd 服务

```bash
sudo cp deploy/ecommerce-compliance.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now ecommerce-compliance
sudo systemctl status ecommerce-compliance --no-pager
curl -s http://127.0.0.1:8000/healthz
```

看到 `{"status":"ok","service_version":"0.4.1","rule_version":"v1.6",...}` 即本机就绪。

## 5. 配 Caddy 自动 HTTPS

```bash
sudo apt install -y debian-keyring debian-archive-keyring apt-transport-https curl
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | sudo gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' | sudo tee /etc/apt/sources.list.d/caddy-stable.list
sudo apt update && sudo apt install -y caddy
```

把 `deploy/Caddyfile` 里的 `api.example.com` 改成你的域名后覆盖安装：

```bash
sudo cp deploy/Caddyfile /etc/caddy/Caddyfile
sudo systemctl reload caddy
```

Caddy 会自动申请并续期证书，无需 certbot。

## 6. 公网验收

```bash
curl -s https://api.example.com/healthz

curl -s -X POST https://api.example.com/api/v1/ecommerce/compliance/check \
  -H "Content-Type: application/json" \
  -H "X-API-Key: 你的key" \
  -d '{"text":"这款面霜七天根治皱纹，全网最低价，央视推荐"}'
```

返回 `code: 0` 且 `hit_count: 2` 即链路打通（命中「七天根治」与「全网最」）。

## Docker 方式（替代 2、4 步）

```bash
cd /opt/ecommerce-compliance-mcp
cp .env.example .env
# 编辑 .env，写入 API_KEY
docker compose up -d --build
docker compose ps
curl -s http://127.0.0.1:8000/healthz
```

需要 MCP streamable-http 时：

```bash
docker compose --profile mcp up -d --build
```

`docker-compose.yml` 已把 API 绑定为 `127.0.0.1:8000`、MCP 绑定为 `127.0.0.1:8001`，不会直接暴露到公网；Caddy 仍按第 5 步配置。容器以非 root、只读文件系统运行，`API_KEY` / `RATE_LIMIT_PER_MINUTE` 从 `.env` 读取。Docker 主机的验收可执行 `python scripts/docker_smoke.py`。镜像细节见 [`docs/docker.md`](../docs/docker.md)。

注意：Docker 容器的 uvicorn 使用 `--forwarded-allow-ips=*`，因为经 Docker NAT 后宿主 Caddy 的来源地址不是回环地址；容器端口本身只发布在 `127.0.0.1`，外部无法直连。若你把容器端口改成 `0.0.0.0` 暴露，必须收紧该参数，或改由网关统一限流。

### Docker + Caddy（生产入口）

`docker-compose.prod.yml` 把 API、MCP 放进内部网络，只由 Caddy 暴露 80/443；API 和 MCP 不再发布宿主端口。适合一台能运行 Docker 的 Linux 主机。

```bash
cp .env.example .env
# 填 API_KEY、MCP_TOKEN、API_DOMAIN、MCP_DOMAIN；两个域名都解析到本机
docker compose -f docker-compose.prod.yml up -d --build
docker compose -f docker-compose.prod.yml ps
curl -s https://你的API域名/healthz
```

Caddy 会自动申请并续期 TLS，证书数据存在 `caddy_data` 卷。`deploy/Caddyfile.docker` 默认使用 `api.localhost` / `mcp.localhost`（内部 CA），本地调试可直接用；公网部署必须换成真实域名。MCP 端点为 `https://你的MCP域名/mcp`，请求需带 `Authorization: Bearer <MCP_TOKEN>`；缺失或错误会由 Caddy 返回 401。

## 日常运维

```bash
sudo journalctl -u ecommerce-compliance -f     # 服务日志
sudo systemctl restart ecommerce-compliance    # 重启
sudo caddy validate --config /etc/caddy/Caddyfile
```

更新版本：

```bash
cd /opt/ecommerce-compliance-mcp
sudo -u ecom git pull
sudo -u ecom .venv/bin/pip install -r requirements.txt
sudo systemctl restart ecommerce-compliance
curl -s http://127.0.0.1:8000/healthz
```

## Nginx 替代方案

已有 Nginx 时，把 Caddy 换成：

```nginx
server {
    listen 443 ssl http2;
    server_name api.example.com;

    ssl_certificate     /etc/letsencrypt/live/api.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/api.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

证书用 `certbot --nginx -d api.example.com` 申请。

## 上线检查清单

- [ ] `/etc/ecommerce-compliance.env` 权限 600，`API_KEY` 不是示例值
- [ ] 8000 只监听 `127.0.0.1`，安全组未放行 8000
- [ ] `https://域名/healthz` 可访问，证书有效
- [ ] 不带 `X-API-Key` 请求返回 401 / 1004
- [ ] 连续请求触发 429 / 1003，`Retry-After` 正常
- [ ] 日志里没有明文 key
- [ ] 规则库变更走 Git，不直接改线上文件
