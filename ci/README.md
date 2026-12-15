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
| 创建按仓库扫描（平台下发，扫描器 clone） | `POST /api/scans/repo`（JSON：`projectId`、`repoUrl`、`repoBranch`、`formats`、`preview`、`enabledEngines` 等） |
| 查询进度/结论 | `GET /api/scans/{id}` → `ScanTaskDto`（`status`、`summary.overall_level`、`summary.overall_score`、`summary.total_findings`） |
| 取消 | `POST /api/scans/{id}/cancel` |

**开关参数**（与平台开关同名，形如 `enableCnVuln=true`，可省略用平台默认）：
`enableAi` `enableCnVuln` `enableMalicious` `enableSourceRisk` `enableVersionPolicy` `enableLicenseCheck` `enableSecretScan` `enableProvenanceCheck` `enableCodeClone` `enableContainerCheck` `enableLifecycleCheck` `enableActivityCheck` `enableCicdCheck`

## 模板

- GitLab CI：[`gitlab-ci.opensca.yml`](./gitlab-ci.opensca.yml)（`include:` 进 `.gitlab-ci.yml`）
- GitHub Actions：[`github-actions.opensca.yml`](./github-actions.opensca.yml)（放到 `.github/workflows/`）
- 按仓库扫描（PR / Renovate 分支预览）：[`github-actions.opensca-pr.yml`](./github-actions.opensca-pr.yml)

## 按仓库扫描（CI/PR/ Renovate 触发）

上面的模板用「zip 上传」进入平台；如果扫描目标是代码仓库（CI、PR、Renovate 升级分支），
用 `POST /api/scans/repo` 让平台直接下发、扫描器 clone：

```http
POST /api/scans/repo
Authorization: Bearer <token>
Content-Type: application/json

{
  "projectId": 30,
  "repoUrl": "https://github.com/org/repo.git",
  "repoBranch": "renovate/lodash-4.x",
  "formats": "json,html",
  "preview": true
}
```

- `repoUrl` / `projectId` 必填（`repoUrl` 缺失 400；**没有 `projectId` 的仓库扫描直接 400**——结果要归属到项目）；
- `preview: true` 表示 **PR 分支预览**：只出报告与门禁，**不计入项目风险统计/列表**（按 `scanTaskId` 查看该次扫描时可见全部发现）；
- 每项目同时运行的仓库扫描 **≤ 2**，超限返回 429；仓库地址受扫描器 SSRF 白名单约束，内网/私有仓库需在扫描器侧放行；
- 扫描完成后照常回调平台：findings 落库、报告登记、风险中心可见；
- **自动复测**（仅仓库扫描）：同一项目下「同 repoUrl + 同 repoBranch」的上一次 COMPLETED 扫描打开着的
  findings，会被自动登记为本次扫描的复测对象，由本次扫描结果自动判定「FIXED / STILL_PRESENT」并回写
  finding 状态。手动上传的扫描没有稳定的仓库身份，不参与自动复测（复测需手动 `POST /api/findings/{id}/retest`）。

### Renovate 自动修复闭环

选型与策略已在仓库就绪：`renovate.json`（vulnerabilityAlerts 随时提 PR）、
`docker-compose.renovate.yml`、`scripts/set-renovate-token.ps1`。平台侧已具备：
按仓库扫描入口 + 自动复测判定。完整闭环：

1. 配 `RENOVATE_TOKEN` 并运行 Renovate（容器/定时任务）→ 开升级 PR；
2. PR 事件 → CI 调 `POST /api/scans/repo`（`preview:true`、branch=PR 分支）→ 平台扫描并落库；
3. PR 合并到默认分支 → 默认分支 CI 再调一次 `POST /api/scans/repo` → 同 repo+branch 连续扫描触发**自动复测**：
   上次扫描的未关闭 findings 自动判定 FIXED / STILL_PRESENT 并回写；
4. 仍缺的外部条件：`RENOVATE_TOKEN`（PAT）、能运行 Renovate 且可达仓库的网络环境；
   PR 内联注释 / Check Run 原生门禁仍未实现（见下表）。

> GitLab 侧同理：把 `POST /api/scans/repo` 接进 PR 流水线，字段相同（`repoUrl`/`repoBranch`/`preview`）。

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
| 自动修复 PR | ⚠️ 平台侧已接通：Renovate 策略/容器/Token 脚本就绪 + 按仓库扫描与自动复测已恢复；**待外部条件**：`RENOVATE_TOKEN` 与 Renovate 运行环境（当前只有 AI 修复草稿） |
