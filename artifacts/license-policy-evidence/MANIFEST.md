# 许可证策略页证据清单

- 采集时间：2026-09-20 16:22:12
- 代码版本：`90500acc`
- 采集对象：真实部署（web 容器 nginx 提供 web/dist；spring-api 提供 /api，Flyway 已升至 v11）
- 采集方式：无头 Chromium 截图 + 关键字断言（`scripts/license-policy-evidence.ps1`）

| 文件 | 证明了什么 |
|---|---|
| `license-policy-page-20260920-162156.png` | 页面真渲染：三类结论汇总、判定明细（含命中规则与义务）、策略配置区、导出按钮 |
| `license-policy-page-20260920-162156.html.txt` | 页面 DOM 文本，供机器复核 |

> 结论分布与 `scripts/verify-license-policy.ps1` 的输出一致（未配置策略→全需审查；导入模板→MIT 等放行；
> 显式 DENY→命中并给出义务）。截图是"页面真的这样显示"的证明，接口验证脚本是"判定逻辑真的这样算"的证明。