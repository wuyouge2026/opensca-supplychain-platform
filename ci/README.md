# OpenSCA × CI 集成（最小可用路径）

**定位**：这是"让开发者用起来"的最小路径 —— **不写任何平台代码**，只用已发布的 REST 接口把扫描接进流水线并在达标时阻断。更深的集成（PR 内联注释、Check Run 门禁）见文末"后续项"。

## 前置

| 变量 | 说明 |
|---|---|
| `OPENSCA_BASE_URL` | 平台地址，如 `http://opensca.example.com:8080` |
| `OPENSCA_TOKEN` | 登录后取得的 JWT（`POST /api/auth/login`，`{"username","password"}` → `.token`），**放流水线密钥，不要写进仓库** |
| `OPENSCA_PROJECT_ID` | 目标项目 ID（平台"项目"里的数字 ID） |
| `OPENSCA_FAIL_LEVEL` | 门禁阈值：命中该等级及以上即失败（`Critical` / `High` / `Medium`） |

## 用到的接口（均为平台已发布接口）

| 动作 | 接口 |
|---|---|
| 创建扫描（上传源码/产物包） | `POST /api/scans?projectId=&formats=&enableXxx=...`（multipart，字段名 `file`） |
| 查询进度/结论 | `GET /api/scans/{id}` → `ScanTaskDto`（`status`、`summary.overall_level`、`summary.overall_score`、`summary.total_findings`） |
| 取消 | `POST /api/scans/{id}/cancel` |

**开关参数**（与平台开关同名，形如 `enableCnVuln=true`，可省略用平台默认）：
`enableAi` `enableCnVuln` `enableMalicious` `enableSourceRisk` `enableVersionPolicy` `enableLicenseCheck` `enableSecretScan` `enableProvenanceCheck` `enableCodeClone` `enableContainerCheck` `enableLifecycleCheck` `enableActivityCheck` `enableCicdCheck`

## 模板

- GitLab CI：[`gitlab-ci.opensca.yml`](./gitlab-ci.opensca.yml)（`include:` 进 `.gitlab-ci.yml`）
- GitHub Actions：[`github-actions.opensca.yml`](./github-actions.opensca.yml)（放到 `.github/workflows/`）

## 注意事项（实测得到）

1. **打包内容决定结论**：目标里**有没有锁文件**（`package-lock.json` / `pom.xml` / `requirements.txt` 等）直接决定依赖类规则（许可证/版本策略/生命周期/来源风险）是否有产出。缺锁文件时平台会记录"依赖清单未取到"降级项——**这是提示而不是报错**。
2. **离线/内网环境**：把 `OPENSCA_NETWORK_MODE=offline` 与 libpack 库包准备好（漏洞库、规则表、许可证快照），否则 trivy 可能因为无法下载漏洞库而无输出。
3. **门禁语义**：`summary.overall_level` 来自平台评分口径（`None/Critical/High/Medium/Low`）。若你的团队以"高危计数"而非"整体等级"为门禁，请改判 `.summary` 里的实际字段或以"风险中心导出"为准。

## 后续项（尚未实现，勿在对外材料中宣称）

| 能力 | 状态 |
|---|---|
| PR/MR **内联注释**（把风险直接标在改动行） | ❌ 未实现 |
| GitLab Commit Status / GitHub **Check Run 门禁**（无需脚本轮询） | ❌ 未实现 |
| Jenkins 官方插件 | ❌ 未实现（可先用本目录的 Jenkinsfile 示例思路，直接调 REST） |
| 自动修复 PR | ❌ 未实现（当前只有 AI 修复草稿） |
