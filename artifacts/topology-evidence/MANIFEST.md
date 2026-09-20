# 供应链拓扑 T5 证据清单

- 采集时间：2026-09-20 15:59:01
- 代码版本：`90500acc`
- 采集对象：真实部署（web 容器 / nginx 提供 web/dist；spring-api 容器提供 /api）
- 采集方式：无头 Chromium 截图 + 关键字断言（`scripts/topology-evidence.ps1`）

| 文件 | 证明了什么 |
|---|---|
| `supply-chain-topology-page-20260920-155850.png` | 拓扑页真的渲染出依赖图（不是白屏）、统计、关键路径文案、Top 节点表（取证项目 id=30） |
| `supply-chain-topology-page-20260920-155850.html.txt` | 页面 DOM 文本，用于机器可查的"页面含关键路径/Top 节点/导出按钮" |
| `supply-chain-topology-appendix-20260920-155850.html` | 管理员从真实接口导出的附录原文（关键路径 + Top 风险节点 + 边明细 + 节点清单） |
| `supply-chain-topology-appendix-20260920-155850.png` | 附录在浏览器里的实际样子 |

> 说明：截图里的"有图/有数"来自取证脚本按接口探测到的**第一个有节点数据的项目**；
> 若库内图数据被清理，脚本会改采空态证据（应看到 notice 原文，而不是一张假图）。