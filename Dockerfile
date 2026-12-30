# syntax=docker/dockerfile:1.7

ARG PYTHON_VERSION=3.12
FROM python:${PYTHON_VERSION}-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HOME=/tmp \
    RULES_PATH=/app/rules/ecommerce_rules.json \
    MAX_TEXT_LENGTH=5000 \
    MAX_BATCH_SIZE=50

WORKDIR /app

RUN groupadd --system app \
    && useradd --system --gid app --no-create-home --home-dir /app --shell /usr/sbin/nologin app \
    && mkdir -p /data \
    && chown app:app /data

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=app:app app ./app
COPY --chown=app:app rules ./rules

# 版本号放在依赖安装与业务代码复制之后，避免仅版本变更导致 pip 依赖层缓存失效
ARG APP_VERSION=0.22.0
LABEL org.opencontainers.image.title="ecommerce-compliance-mcp" \
      org.opencontainers.image.description="电商直播话术合规校验 REST API 与 MCP 服务" \
      org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.licenses="Proprietary"

USER app

# REST API 镜像
FROM base AS api

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["python", "-c", "import json, sys, urllib.request; data = json.loads(urllib.request.urlopen('http://127.0.0.1:8000/readyz', timeout=2).read()); sys.exit(0 if data.get('status') == 'ready' else 1)"]

# 容器只把端口发布到宿主机回环地址，信任宿主反向代理传来的 X-Forwarded-For
# 关闭默认 Server 头与重复访问日志（应用层已输出结构化 JSON 访问日志），并限制并发与优雅关闭时间
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips=*", "--no-server-header", "--no-access-log", "--limit-concurrency", "200", "--timeout-keep-alive", "5", "--timeout-graceful-shutdown", "30"]

# MCP streamable-http 镜像（同一份业务代码，额外安装 mcp 依赖）
FROM base AS mcp

USER root
COPY requirements-mcp.txt .
RUN pip install --no-cache-dir -r requirements-mcp.txt
USER app

EXPOSE 8001

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["python", "-c", "import json, sys, urllib.request; data = json.loads(urllib.request.urlopen('http://127.0.0.1:8001/readyz', timeout=2).read()); sys.exit(0 if data.get('status') == 'ready' else 1)"]

CMD ["python", "-m", "app.mcp_server"]
