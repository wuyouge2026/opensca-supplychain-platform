# OpenSCA 平台 API 门户（G-20）

面向集成方（CI/CD、SDK、脚本）的公开 API 说明。全部端点经 nginx 单一前门
`/api/**` 访问，请求需 `Authorization: Bearer <token>`（登录获取）。

## 快速开始

```bash
# 1. 登录取令牌
curl -s -X POST "$BASE/api/auth/login" \
  -H "Content-Type: application/json" \
  -d '{"username":"ci-bot","password":"***"}'          # → {"token":"...","expiresAt":...}

# 2. 发起扫描（上传制品）
curl -s -X POST "$BASE/api/scans" -H "Authorization: Bearer $TOKEN" \
  -F projectId=12 -F formats=json,html,cyclonedx \
  -F enableMisconfigCheck=true -F scanScope=direct_only \
  -F file=@target/app.zip

# 3. 轮询任务 / 下载报告
curl -s "$BASE/api/scans/76" -H "Authorization: Bearer $TOKEN"
curl -s "$BASE/api/reports?scanTaskId=76" -H "Authorization: Bearer $TOKEN"
curl -s "$BASE/api/reports/369/download" -H "Authorization: Bearer $TOKEN" -o report.json
```

## 核心端点

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/api/auth/login` | 口令登录（限流 10/min；OIDC 环境另有 `/api/auth/oidc/*`，见下） |
| GET  | `/api/health` | 健康检查（豁免限流） |
| POST | `/api/scans` | 发起扫描（multipart：file + 参数，见上） |
| GET  | `/api/scans/{id}` | 任务详情：status/progress/summary（含 verdict 评价结论与 compliance_mapping 合规覆盖） |
| POST | `/api/scans/{id}/cancel` | 取消（CREATED/QUEUED/RUNNING） |
| GET  | `/api/findings` | 风险发现（0 基分页 `page`/`size` + `X-Total-Count`；severity/status/projectId 筛选） |
| GET  | `/api/reports` | 报告列表（`?scanTaskId=` 过滤，租户内可见） |
| GET  | `/api/reports/{id}/download` | 报告下载 |
| GET  | `/api/auth/oidc/authorize-url` | OIDC：取跳转地址（仅 `OPENSCA_OIDC_ENABLED=true` 时存在） |
| POST | `/api/auth/oidc/callback` | OIDC：授权码换平台会话（LoginResponse 同口令登录） |

## 扫描参数（multipart 字段）

| 字段 | 默认 | 说明 |
|---|---|---|
| projectId / projectName | — | 项目归属；仅给 projectName 时自动幂等建项（同租户同名复用） |
| formats | json,html,cyclonedx | 输出格式；追加 `spdx` 生成 SPDX SBOM |
| enableCicdCheck | false | CI/CD 工作流审计（zizmor） |
| enableMisconfigCheck | false | IaC/镜像配置合规（trivy config） |
| scanScope | all | `all` 全量 / `direct_only` 仅直接依赖 |
| enableAi | false | AI 恶意组件判定（需平台已配置模型） |
| enableSecretScan 等 | false | 其余检测器开关见 OpenAPI |

## 评价结论（verdict）

`summary.verdict.level` ∈ `pass | warn | block`，阈值可由部署方环境变量覆盖：
`OPENSCA_VERDICT_BLOCK_SEVERITY`（默认 critical）、`OPENSCA_VERDICT_BLOCK_MAX`（默认 0）、
`OPENSCA_VERDICT_WARN_SEVERITY`（默认 high）、`OPENSCA_VERDICT_WARN_MAX`（默认 0）。
CI 门禁可直接按 level 拦截（SDK/CLI 的 `gate` 命令已内置）。

## 限流

按真实客户端 IP 分桶：默认 100 req/min；`/api/scans*` 10/min；登录 10/min；
超限 429 + `Retry-After`。多实例部署时桶由 Redis 共享。

## 机器可读规范

本目录 `opensca-openapi.yaml` 为公开端点的 OpenAPI 3.0 子集（可导入 Postman/Swagger UI）。
