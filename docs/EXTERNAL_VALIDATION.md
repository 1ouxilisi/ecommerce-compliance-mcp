# 外部验证协议（External Validation）

目标：收集 **3 条独立外部复现 / 部署反馈**，把“仓库内自测”与“外部可复现证据”分开记录；不把自测写成外部证据。

## 当前状态（2027-01-02）

- 外部独立反馈：**0 / 3**
- 公开征集 Issue：[#1](https://github.com/1ouxilisi/ecommerce-compliance-mcp/issues/1)
- 反馈入口：使用仓库的 [External validation report](https://github.com/1ouxilisi/ecommerce-compliance-mcp/issues/new?template=external-validation.yml) Issue 模板

## 一条有效外部反馈是什么

1. 在**非仓库作者维护**的机器 / 环境（独立容器、虚拟机或另一台主机）按 README 的 5 分钟路径执行；
2. 至少完成一项：
   - `python scripts/evaluate.py --out reports/BENCHMARK.md`（期望 95/95）；或
   - `python scripts/docker_smoke.py`（期望构建 / 启动 / 鉴权 / 检测 / MCP 端口通过）；或
   - 实际启动 REST 或 MCP 服务并调用 `/check` 或 `check_compliance` 得到结构化结果；
3. 在 Issue 中如实填写：OS、Python 版本、Docker 版本（如适用）、执行的命令、结果、耗时与脱敏后的报错；
4. 可以附上日志片段，但不要贴 API Key、内网地址或客户原文。

## 记录格式

```text
验证编号：EV-001
环境：Ubuntu 24.04 / Python 3.12 / Docker 27.x
执行路径：本地 Python / Docker / REST / MCP
结果：PASS / FAIL
证据：命令输出最后 10 行或 Issue 链接
问题：无 / 脱敏后的报错
```

## 三条反馈的覆盖建议

| 编号 | 目标环境 | 最少验证内容 | 状态 |
|---|---|---|---|
| EV-001 | Linux + Python 本地 | 规则评测 95/95 + 快速测试 18 passed | 待收集 |
| EV-002 | Docker 单机 | `docker_smoke.py` 通过 / 可复跑失败原因 | 待收集 |
| EV-003 | REST 或 MCP 实际调用 | `/check` 或 `check_compliance` 返回结构化命中 | 待收集 |

> 外部反馈只证明“在另一个环境可复现 / 可运行”，不等同于第三方法律结论或全面安全审计。
