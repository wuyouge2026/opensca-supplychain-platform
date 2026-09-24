# 功能与性能测试资产（OpenSCA 供应链安全评估平台）

本目录与 `scripts/qa/` 是 2026-09-24 全量功能/性能测试的**可复跑资产**：脚本只依赖标准库
（Python 3.11+ / PowerShell 7 + 本机 Edge 或 Chrome），全部走真实 HTTP，不含 mock。

## 目录

| 路径 | 内容 |
|---|---|
| `docs/testing/defects.md` | 缺陷清单（D1–D10）：现象、复现命令、影响、根因初判、修复方向 |
| `docs/testing/modules-inventory.md` | 功能模块清单：47 模块 / 214 端点 / 54 前端路由 / 47 页面组件（含来源行号） |
| `docs/testing/coverage-ledger.md` | 端点级覆盖率台账与未覆盖明细 |
| `scripts/qa/*.py` `scripts/qa/*.ps1` | 测试执行脚本（见下） |

## 运行顺序

```powershell
cd scripts/qa

# 1. 端点清单（FastAPI 取实时 /openapi.json，Spring 解析源码）
python inventory.py                     # → endpoints.json / modules-inventory.md

# 2. 逐模块功能用例 + 全量 GET 冒烟（自动登录取令牌；凭据来自仓库根 .env，不打印）
pwsh with-env.ps1 run_functional.py     # → functional-results.json / sweep-results.json

# 3. 补充模块用例（SBOM/检查表/证据/合规/许可证…）与服务间内部端点
pwsh with-env.ps1 module_extra.py       # → extra-results.json
pwsh with-env.ps1 internal_probe.py     # → internal-results.json（需 .env 的 OPENSCA_INTERNAL_TOKEN）

# 4. 前端多路由渲染巡检（headless Chromium：DOM 体积 + 控制台错误 + 图表挂载）
pwsh ui-sweep.ps1                       # → ui-sweep-results.json

# 5. 覆盖率台账
python coverage_ledger.py               # → coverage-ledger.md

# 6. 性能（限流感知：阈值探测 / paced 延迟分位 / 多客户端并发 / 资源采样）
pwsh with-env.ps1 run_perf2.py          # → perf-results.json

# 7. （可选）模块清单里的前端路由部分
python append_frontend_inventory.py
```

## 关键约束（复跑前必读）

1. **平台有限流**：`RateLimitFilter` 对同一客户端 IP 限制 100 请求/分钟（`/api/scans*` 为 10/分钟），
   超限返回 429。压测若不做 pacing 或不分客户端，测到的只是限流器的拒绝速度，**数据无效**。
   `run_perf2.py` 已按此设计（单客户端 paced ≤96/min；并发阶段用 8 个独立 `X-Forwarded-For` 客户端）。
2. **凭据**：`with-env.ps1` 从仓库根 `.env` 读取 `OPENSCA_ADMIN_USERNAME/PASSWORD`、
   `OPENSCA_INTERNAL_TOKEN` 注入进程环境；任何脚本与产物中都不得出现密文。
3. **数据副作用**：`run_functional.py` 会对真实 finding 提交复核并**发起一次真实复测**（创建扫描任务、
   写 `finding_retest`）。请在可接受副作用的测试库执行。
4. **`ui-sweep.ps1`** 会在 `web/dist` 临时写入同源 shim 页（`__uisweep.html`）注入会话后跳转，
   结束即删除；如 nginx 只读挂载该目录，请改用可写副本。
5. 脚本仓库根定位：向上或向下的 `opensca/` 目录中查找同时含 `web/src` 与 `spring-api` 的目录，
   因此放在 `opensca/scripts/qa/` 或工作区临时目录都能直接运行。
