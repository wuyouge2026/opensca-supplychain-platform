# 资产梳理导航重构 A+B：让"盘点资产"就地可达（2026-12-17）

## 背景

资产是扫描的产出，但导航里「资产梳理」分组（资产中心 / SBOM 中心 / 二进制制品 /
供应链拓扑）没有扫描入口——用户想在资产侧找"怎么把组件盘进来"，只能知道去
「技术评估 → 扫描中心」。同时审计指出 ProjectDetail 的 `/scans?projectId=` 深链
被 Scan.jsx 丢弃（从没读过查询串），AssetCenter 的 projectId 过滤也没有接上
（页面只传 customerId）。

本次改动仅前端（`web/`），`spring-api/`、`opensca_scanner/` 未动，未重启容器；
`web/dist` 已重新构建（nginx 直接服务 dist）。

## A. 导航重组

- **navGroups.jsx**：资产梳理分组新增 `上传制品扫描`（`/scans/upload`），排在
  资产中心之后；既有四项与 客户与项目 / 技术评估 分组结构零变化。
- **路径选型（决策）**：选独立路径 `/scans/upload` 而非 spec 备选的
  `/scans?from=assets&upload=1` 查询串。原因：`routes.registry.test.jsx` 的孤儿校验
  用 `routeToRegExp` 把导航路径与注册表路径做整串正则匹配，查询串永远匹配不上，
  会被判成"导航项没有对应路由"。`/scans/upload` 与既有 `/scans/history` 同一模式：
  两条路径共用 ScanCenter 组件（registry.jsx 同一行模式注册，gate=CUSTOMER）。
- **「预打开上传表单」的实现**：`/scans/upload` 天然就是上传表单——`/scans` 渲染
  ScanCenter，其未知路径兜底落到第一个 Tab（单项目扫描 = Scan.jsx 上传表单），
  无需额外 query 协议。
- **返回路径**：Scan.jsx 读 `?from=assets`，渲染「返回资产中心」
  （`data-testid="scan-back-to-assets"`，navigate('/assets')）。资产梳理分组入口的
  最终形态是 `/scans/upload`（无查询串也工作；深链组合 `?from=assets` 仍支持）。
  无 `from` 参数时零打扰（普通扫描中心访问者看不到返回按钮）。

## B1. 资产中心内嵌扫描入口

- 头部「新建资产」左侧新增「上传制品扫描」（`data-testid="asset-scan-upload"`），
  权限口径与扫描页一致：`scan:create`（Permission.SCAN_CREATE），无权限 fail-closed
  不渲染——与「不显示点了会 403 的按钮」的项目原则对齐。
- 弹窗：所属项目 Select（来自页面已在拉取的 `fetchProjects({ customerId })` 列表，
  打开时默认带当前项目过滤态）+ 文件选择（与 Scan.jsx 相同的虚线拖放区样式；
  Scan.jsx 没有 ACCEPT 常量、文件输入不带 accept 属性，此处保持一致不额外收窄）。
- **提交路径与 Scan.jsx 逐字一致**：
  1. 直传通道：`uploadFileDirect(file)`（预签名 PUT MinIO）→
     `createObjectScan({ projectId, projectName: file.name, inputObjectKey, sourceObjectName, enabledEngines: undefined })`
     ——不传 engines = 后端全引擎（`ScanEngines.normalize(null)` 契约），行为与
     扫描中心"默认全勾"一致。
  2. 直传失败回退 multipart：`submitScan(FormData)`，字段 `file` + `projectId` +
     `projectName`（后端 `ScanController.create` 的 `@RequestParam projectId` 已验证存在）。
  3. 403/归属校验失败直接终止并给可操作提示（Scan.jsx 同款判定：HTTP 403 或消息含
     "归属不一致/客户视角"）；两条通道都失败时错误留在弹窗内（`asset-scan-error`），
     不静默。

### Post-scan UX 决策（spec 要求显式记录）

**选了「跳转 + 过滤态写 URL」，没选「本页轮询」。** 上传被受理后：

1. `navigate('/scans/{scanTaskId}')` 跳扫描详情页（既有页面承载进度/取消，不重复造轮子）；
2. 跳转前把项目过滤写进 URL（`/assets?projectId={projectId}`）——**过滤态即 URL**。

理由：资产同步发生在扫描 **COMPLETED** 之后，上传扫描从分钟级到小时级不等，
本页轮询等 COMPLETED 再刷新的时长不可控，还会把用户钉在列表页；详情页已展示
进度与取消。过滤态放在 URL 而非内存 state 是 self-review 阶段纠正的关键点：
`navigate` 会卸载 AssetCenter，内存过滤态必丢；URL 态让用户从 `/scans/77`
**返回（浏览器回退）资产中心时过滤自动恢复**，新盘点出的组件立即按项目可见
（fetchAssets 挂载时拉全量 + 客户端过滤，无需服务端重查）。深链
`/assets?projectId=N` 与「选回全部项目清掉参数」同样被测试锁定。
代价与边界：用户需从详情页手动返回资产中心看结果（详情页有进度引导）。

## B2. 项目过滤

**关键验证结果：后端不支持 projectId 过滤。** `AssetController.list` 只有
`@RequestParam(required=false) Long customerId`（`AssetService.listAssets(Long customerId)`），
没有 projectId 参数；本次禁改 `spring-api/`，因此过滤在客户端做：

- AssetCenter 工具卡新增「项目过滤」Select（`data-testid="asset-project-filter"`），
  默认「全部项目」= 改造前行为；`fetchAssets({ customerId })` 口径不变（租户隔离
  仍在服务端保证），选中项目后对已拉取行做 `a.projectId === filter` 过滤。
  项目下拉由 customerId 范围化（fetchProjects 已按客户过滤），两过滤器可组合。
- 测试锁定：`fetchAssets` 恒以 `{ customerId }` 调用；选中 #51 只显示该项目资产；
  切回「全部项目」恢复全量。

## B3. Scan.jsx `?projectId=` 预填

- `useSearchParams` 读 `projectId`，项目列表就位后 `setProjectId(String(id))`
  （null 判定：用户已手动改选不覆盖）。`/scans?projectId=43`（ProjectDetail 老链接）
  与 `/scans/upload?projectId=42` 都生效——审计项"参数被丢弃"修复。
- 同时生效的 `?from=assets` 返回提示见 A。

## 测试（TDD，全部先红后绿）

新增 1 个测试文件 + 扩展 2 个：

| 文件 | 新增用例 | 覆盖 |
|---|---|---|
| `test/Scan.deepLink.test.jsx`（新） | 6 | ?projectId 预填（/scans 与 /scans/upload、无参数不预填）；?from=assets 返回提示（单独、组合、缺省不渲染） |
| `test/routes.registry.test.jsx` | 4 | navGroups 资产梳理含新入口且分组结构完整；其他分组不漂移；/scans/upload 注册且与 /scans 同组件；不被 /scans/:scanId 吞掉 |
| `test/Layout.nav.test.jsx` | 1 | 侧栏资产梳理分组展开后可见「上传制品扫描」 |
| `test/AssetCenter.test.jsx` | 10 | 项目过滤 4（默认/过滤+写 URL/深链挂载即过滤/切回全部清参数）+ 上传扫描 6（按钮开弹窗、无权限 fail-closed、空表单拦截、直传成功→跳 /scans/{id}、multipart 回退、双失败可读错误） |

## 门禁输出（全部通过）

```
npm run typecheck   → tsc --noEmit 通过
npx eslint src      → 0 errors（8 warnings 全部为未触碰文件的既有告警）
npx vitest run      → 76 files / 620 tests / 0 failures（基线 75/599/0：+1 文件 +21 用例）
npm run build       → ✓ built in 24.94s（chunk 体积告警为既有状态）
```

## 影响面与回归

- `navGroups.jsx`（+1 项 + 注释）、`routes/registry.jsx`（+1 路由）、
  `pages/Scan.jsx`（useSearchParams + from 提示）、`pages/AssetCenter.jsx`
  （URL 驱动过滤 + 弹窗 + 头部按钮）、3 个测试文件 + 1 个新测试文件。
- 既有 testid 全部保留（asset-create-open / asset-edit / asset-delete /
  asset-export-csv / asset-license-analysis / scan-engine-picker 等均未动）；
  新增 asset-scan-upload / asset-scan-submit / asset-scan-error /
  asset-project-filter / scan-back-to-assets。
- 已知限制（记账）：① 项目过滤在客户端做，超长资产列表时全量拉取不变——
  服务端支持 projectId 后应把过滤下沉（参数名按后端届时定义）；② 新导航项不做
  权限显隐，无 scan:create 用户点进去会看到既有的 scan-create-forbidden 提示，
  与「扫描中心」入口现状一致。
