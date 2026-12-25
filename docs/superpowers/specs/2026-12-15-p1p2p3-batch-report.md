# P1/P2/P3 批次实施与端到端验证报告

日期：2026-12-15
范围：差距复核（`2026-12-15-final-gap-assessment.md`）中用户点名的 7 项

---

## P1

### PDF 报告 ✅（彻底修复）

| 步骤 | 结果 |
|---|---|
| Dockerfile：`playwright` + `chromium --with-deps` 进镜像（`INSTALL_PDF_DEPS` 开关，npmmirror 下载源） | ✅ 构建通过 |
| 路径钉住：浏览器装到 `/opt/ms-playwright`（中性路径；`/root/.cache` 被 700 权限挡住、`/app/.cache` 与构建 HOME 不一致，均实测踩过） | ✅ |
| 实测 | `POST /api/projects/50/reports {formats:["pdf"]}` → 200，报告 644，下载 **219,831 bytes，`%PDF-1.4`**，全新容器无需任何手工步骤 |

修复过程踩坑记录（都进了 Dockerfile 注释）：① slim 镜像缺 `libatomic1`（playwright driver node 起不来）；② cdn.playwright.dev 国内限速 → npmmirror；③ 浏览器路径与 HOME 不一致 + /root 700 权限。

### 自动修复（Renovate）—— 剩一项真正的外部输入

- 平台侧全部就绪：镜像已拉取（`renovatebot/renovate:43-full`）、策略/容器/脚本早已在库、按仓库扫描 + 自动复测已恢复。
- **dry-run 实测：`github.com token 401 unauthorized` → `.env` 里的 `RENOVATE_TOKEN`（`github_pat_***…`，已打码）已失效。**
- **需要用户提供新的 GitHub PAT**（fine-grained，Contents+Pull requests 读写）。换 token 后：`docker compose --profile renovate -f docker-compose.renovate.yml run --rm renovate --dry-run=lookup` 即可验证。
- CI 侧新增 `ci/github-actions.opensca-pr.yml`（PR 分支 preview 扫描模板）+ README 闭环说明。

---

## P2

### 处置闭环真实运转 ✅（两条真实闭环）

| 闭环 | 数据 |
|---|---|
| 手动复测 → FIXED | 构造"已修复"制品上传（任务 115）→ `retest(2506, baseline=115)` → 复测任务 116 → **finding 2506 = FIXED**，retest #14 DONE/FIXED |
| CI 自动复测 → FIXED（仓库扫描） | 真实 git 仓库（本地 dumb-HTTP）：任务 120 提交含 AWS 凭据 → 检出 2836（OPEN）→ 提交移除 → 任务 121 → **autoBind 自动登记 retest #15 → 判定 FIXED**（previous_status=OPEN 保留），审计 `RETEST_RESOLVED` |

`finding_retest` 现有 DONE/FIXED ×5、DONE/STILL_PRESENT ×2、FAILED ×1——两条判定路径都有真实数据。

### 仓库扫描 E2E ✅（全链路）

`POST /api/scans/repo` → 平台派发 → scanner clone（本地 dumb-HTTP git 服务，`host.docker.internal` 已加 `OPENSCA_ALLOWED_OUTBOUND_HOSTS` 白名单——顺带发现该变量**此前在 compose 未透传**，已修正）→ 扫描 → 回调 → findings 落库 → 同仓库连续扫描自动复测判定。
项目 63（repo-e2e）5 次扫描全链路完成；参数校验（缺 projectId/repoUrl → 400）此前已实测。

### 服务端分页 ✅

- `GET /api/findings/search`（page/pageSize≤200 + keyword + 全部过滤）+ `GET /api/findings/summary`（未关闭口径、含 info/unknown 桶）
- 实测：`?projectId=50&page=2` → total=522/10 条；`keyword=lodash` → total=6；summary → `{total:522, open:517, critical:25, high:96, medium:321, low:19, info:56}`
- 前端 RiskCenter 切换进行中（frontend-p2p3 任务）

---

## P3

### 统一评分落库 + 历史趋势 ✅

- **V29** `project_risk_score`（无 FK：快照是历史事实，项目删除后保留）；评分请求在 `basis != NONE` 时落快照（失败只 WARN 不影响请求）
- `GET /api/projects/{id}/risk-score/history?limit=` 实测：项目 50 已有快照（score=80.0 较高风险）
- 前端趋势卡进行中（frontend-p2p3 任务）
- 已知取舍：每次评分请求都落一条快照（无去抖）；权重/阈值仍是产品常量

### 客户门户配套 ✅（后端）

- 显式解绑：`PUT /system/users/{id}` `clearCustomer:true`（幂等）；`clearCustomer+customerId` 同传 → 400 可读错误；自解绑拒绝——全部实测通过
- 绑定 UI 进行中（frontend-p2p3 任务）

---

## 门禁

| 项 | 结果 |
|---|---|
| 后端 | **676 run / 0 failures / 4 skipped**（+23 新测试）；修复双构造器装配问题后部署 healthy |
| 迁移 | V29 已应用 |
| PDF | 新镜像容器实测 200（219KB，`%PDF-1.4`） |
| 前端 | frontend-p2p3 任务运行中（完成后补最终门禁数字） |

## 未决

1. **Renovate 需要新 PAT**（唯一剩余项，用户输入）
2. 仓库扫描的 SSRF 白名单为 E2E 加了 `host.docker.internal`（dev 配置；生产应放行真实内网 git 主机名）
3. 测试数据留存：项目 63（repo-e2e，5 次扫描）、项目 50 的 fixed-sample 扫描 115、测试账号 portal_verify（已禁用）——均为真实闭环证据，保留
4. 评分快照无去抖：频繁刷新会产生同值行
