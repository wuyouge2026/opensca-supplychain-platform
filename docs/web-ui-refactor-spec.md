# OpenSCA Web UI 重构规格说明书

> 基于《10.OpenSCA 供应链安全风险评估 Web 页面结构设计.docx》

## 一、导航栏重构

**当前**：总览 / 扫描 / 扫描历史 / 检测规则 / 外部引擎 / AI 检测 / 设置
**目标**：仪表板 / 资产清单 / SBOM 中心 / 风险发现 / 策略配置 / 报告中心

修改 `web/src/components/Layout.jsx`：

```jsx
const navItems = [
  { label: '仪表板', path: '/', icon: <DashboardIcon /> },
  { label: '资产清单', path: '/assets', icon: <InventoryIcon /> },
  { label: 'SBOM 中心', path: '/sbom', icon: <DescriptionIcon /> },
  { label: '风险发现', path: '/findings', icon: <BugReportIcon /> },
  { label: '策略配置', path: '/policy', icon: <PolicyIcon /> },
  { label: '报告中心', path: '/reports', icon: <AssessmentIcon /> },
]
```

底部增加用户头像区域（支持角色显示和主题切换）。

## 二、仪表板强化（Dashboard.jsx）

**目标**：从 4 个 KPI 扩展到 6 个，增加 4 个 ECharts 图表

### 2.1 KPI 卡片区（6 个指标）

| 指标 | 图标 | 颜色 |
|------|------|------|
| 项目总数 | `SecurityIcon` | `#2563eb` |
| 组件总数 | `InventoryIcon` | `#7c3aed` |
| 漏洞总数 | `WarningIcon` | `#f97316` |
| 严重漏洞数 | `ErrorIcon` | `#dc2626` |
| 平均风险分 | `ScoreIcon` | `#16a34a` |
| 合规率 | `CheckCircleIcon` | `#10b981` |

Mock 数据增加「同比变化」箭头（▲2 / ▼5）。

### 2.2 中部可视化分析区（4 个 ECharts 图表）

需要安装 ECharts：`npm install echarts echarts-for-react`

| 位置 | 图表 | 说明 |
|------|------|------|
| 左上 | 风险等级分布 | 圆环图（严重/高危/中危/低危） |
| 右上 | 风险趋势 | 折线图（最近 7 天风险分变化） |
| 左下 | 项目风险排行 | 水平条形图（Top 10 项目） |
| 右下 | 组件生态分布 | 饼图（npm/Python/Go/Java 等） |

### 2.3 底部区域增强

增加「高危组件 Top 5」表格 + 「许可证合规概览」饼图，置于最近扫描表左侧。
布局改为 3 列：高风险 Top 5 | 许可证合规 | 最近扫描

## 三、新增：资产清单页（AssetInventory.jsx）

路由：`/assets`

### 3.1 顶部筛选栏
- 项目筛选（下拉）
- 生态筛选（npm/Python/Java/Go/Rust/.NET/PHP）
- 风险等级筛选（严重/高危/中危/低危/安全）
- 搜索框（组件名称模糊搜索）
- 导出按钮（CSV/Excel）

### 3.2 主表格

列：组件名称 / 版本 / 生态 / 使用项目数 / 漏洞总数 / 严重漏洞数 / 风险分 / 许可证 / 操作

表格支持：列排序、分页、行点击打开详情抽屉。

### 3.3 组件详情抽屉（右侧滑出）
- 基本信息卡片：组件名、版本、生态、许可证、PURL
- 漏洞列表：CVE ID / CVSS / 等级 / 修复版本
- 使用项目列表
- 操作按钮：忽略 / 标记已审核

Mock 数据 15-20 条，覆盖 4-5 个生态。

## 四、新增：SBOM 中心页（SBOMCenter.jsx + SBOMDetail.jsx）

路由：`/sbom`（列表），`/sbom/:projectName`（详情）

### 4.1 SBOM 列表页
表格列：项目名称 / SBOM 版本 / 生成时间 / 组件数量 / 风险等级 / 操作（查看详情 / 下载）

### 4.2 SBOM 详情页（双栏布局）

**左栏：依赖树**
- 使用 MUI TreeView 或自定义递归组件
- 根节点为项目名，子节点为直接/传递依赖
- 支持展开/折叠/搜索高亮

**右栏：组件详情面板**
- 点击左栏节点时更新
- 基本信息卡片
- 漏洞列表（CVE / 风险分 / 修复版本）
- 许可证卡片
- 依赖路径

## 五、新增：风险发现页（RiskFindings.jsx + FindingDetail.jsx）

路由：`/findings`（列表），`/findings/:cveId`（详情）

### 5.1 漏洞列表页
筛选栏：项目筛选 / 严重程度 / 状态（待处理/已忽略/已修复）/ 发现类型 / CVE 搜索

主表格：CVE ID / 标题 / 严重程度 / CVSS 分 / 影响组件 / 所属项目 / 状态 / 操作

批量操作：批量标记已忽略 / 批量导出 / 批量添加到处理计划

### 5.2 漏洞详情页
头部：CVE ID / 标题 / 严重程度徽章 / CVSS 分 / 状态 / 修复版本
描述区
影响范围表格：项目名 / 受影响组件版本 / 依赖路径
修复建议
参考链接

## 六、新增：策略配置页（PolicyConfig.jsx）

路由：`/policy`

### 6.1 评分策略
六维权重配置滑块（带百分比显示）：
- 漏洞密度（默认 25%）
- 利用难度（默认 20%）
- 恶意风险（默认 20%）
- 许可证风险（默认 15%）
- 来源风险（默认 10%）
- 版本策略（默认 10%）

权重总和自动校验（需等于 100%），不等于时显示警告。

### 6.2 策略闸门
阻断阈值：
- 风险分阈值滑块
- 阻断恶意包（开关）
- 阻断许可证违规（开关）
- 阻断高危及以上漏洞数量

### 6.3 全局策略清单
表格：策略名称 / 生效范围 / 条件 / 动作（阻断/告警/仅记录）/ 状态

## 七、新增：报告中心页（ReportCenter.jsx）

路由：`/reports`

### 7.1 报告列表
报告名称 / 生成时间 / 格式 / 状态（生成中/已完成/失败）/ 操作

### 7.2 生成报告向导
三步式流程（Stepper 组件）：
- 步骤1：选择项目（单选或多选）
- 步骤2：选择格式（HTML / PDF / JSON）
- 步骤3：配置选项（包含SBOM / 包含SAST / 包含AI分析）
- 点击生成 → 跳转列表

## 八、路由更新（App.jsx）

```jsx
<Route path="/" element={<Dashboard />} />
<Route path="/assets" element={<AssetInventory />} />
<Route path="/sbom" element={<SBOMCenter />} />
<Route path="/sbom/:projectName" element={<SBOMDetail />} />
<Route path="/findings" element={<RiskFindings />} />
<Route path="/findings/:cveId" element={<FindingDetail />} />
<Route path="/policy" element={<PolicyConfig />} />
<Route path="/reports" element={<ReportCenter />} />
```

保留旧页面（scan / history / rules / engines / ai / settings）作为子路由或隐藏入口。

## 九、ICON 导入

在 Layout.jsx 中新增 MUI Icons：
- `InventoryIcon` 从 `@mui/icons-material/Inventory`
- `BugReportIcon` 从 `@mui/icons-material/BugReport`
- `PolicyIcon` 从 `@mui/icons-material/Policy`
- `AssessmentIcon` 从 `@mui/icons-material/Assessment`
- `DescriptionIcon` 从 `@mui/icons-material/Description`

## 十、执行顺序

1. Layout 导航栏重构（新侧边栏 + 路由）
2. 安装 ECharts 依赖
3. Dashboard 增强（6 KPI + 4 ECharts + Mock 数据）
4. AssetInventory 新页面（表格 + 筛选 + 详情抽屉）
5. SBOMCenter + SBOMDetail 新页面（树形视图）
6. RiskFindings + FindingDetail 新页面（筛选 + 详情）
7. PolicyConfig 新页面（权重滑块 + 闸门配置）
8. ReportCenter 新页面（列表 + 生成向导）
9. App.jsx 路由更新
10. Vite build 验证
