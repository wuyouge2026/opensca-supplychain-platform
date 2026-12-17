/**
 * 左侧导航配置（2026-12-12 参考版模式重构）。
 *
 * 结构：4 大「分区」+ 区内页面项平铺——分区标题是 11px 灰字小节标签
 * （不可点击，由 Layout 渲染为 cs-nav-section-label 形态），页面项直接
 * 平铺，到任何页面 1 次点击。这与 CyberStrikeAI 参考前端的
 * NAV_SECTIONS（工作台/安全作业/能力中心/平台管理）模式一致。
 *
 * 分区语义（按供应链评估业务流）：
 * - 工作台：仪表板（登录落地页）
 * - 安全作业：建档 → 资产 → 技术检测 → 管理检测 → 风险处置 → 报告交付
 *   （评估流程的全部执行页面，按业务流顺序排列）
 * - 平台管理：AI 配置 / 审计 / 系统设置（ADMIN）
 *
 * 子级约定：带 children 的项（扫描中心/检查表评估/复核与复测/工具与引擎）
 * 保持受控展开——点击父项跳转 + 展开子级；工具明细不再展开（从工具总览页点进去）。
 * 与 routes/registry.jsx 的契约由 test/routes.registry.test.jsx 校验。
 */
import DashboardIcon from '@mui/icons-material/Dashboard'
import MemoryIcon from '@mui/icons-material/Memory'
import PeopleIcon from '@mui/icons-material/People'
import Inventory2Icon from '@mui/icons-material/Inventory2'
import CloudUploadIcon from '@mui/icons-material/CloudUpload'
import ChecklistIcon from '@mui/icons-material/Checklist'
import BugReportIcon from '@mui/icons-material/BugReport'
import SummarizeIcon from '@mui/icons-material/Summarize'
import SettingsIcon from '@mui/icons-material/Settings'
import LockIcon from '@mui/icons-material/Lock'
import SmartToyIcon from '@mui/icons-material/SmartToy'
import HistoryIcon from '@mui/icons-material/History'

/**
 * 分区列表。
 *
 * 每个分区：{ id, label, items }。
 * items 内的项：{ label, path, icon, children?, adminOnly? }——
 * children 为受控子级（点击父项展开）；adminOnly 在 Layout 过滤。
 */
export const navGroups = [
  {
    id: 'workspace',
    label: '工作台',
    items: [
      { label: '仪表板', path: '/', icon: <DashboardIcon /> },
      // AI 助手：2026-12-14 从「动作项（打开右侧抽屉）」改为**页面项**。
      // 抽屉保留为快捷入口（右下角悬浮按钮 / 任意页面随问），但导航里点的是独立页
      // /copilot：全屏会话列表 + 消息流，适合长时间对话。契约测试因此也把它计入导航路径。
      { label: 'AI 助手', path: '/copilot', icon: <SmartToyIcon /> },
    ],
  },
  {
    id: 'operations',
    label: '安全作业',
    items: [
      // ── 客户与项目：建档。以客户为中心建项目，项目再挂资产 ──
      {
        label: '客户与项目',
        icon: <PeopleIcon />,
        children: [
          { label: '客户中心', path: '/customers' },
          // 项目中心此前只从"客户详情 → 新建项目"进入，导航里没有入口；
          // 业务流里"建立项目"是独立一步，这里补上。
          { label: '项目中心', path: '/projects' },
          { label: '供应商中心', path: '/suppliers' },
        ],
      },
      // ── 资产梳理：项目关联的资产与其关系 ──
      {
        label: '资产梳理',
        icon: <Inventory2Icon />,
        children: [
          { label: '资产中心', path: '/assets' },
          // 资产是扫描的产出：盘点资产的第一步是上传制品跑扫描，入口必须就地可达，
          // 否则用户在"怎么把组件盘进来"这一步找不到路（只在技术评估分组里有扫描中心）。
          // /scans/upload 与 /scans 同渲染 ScanCenter，注册表校验见 routes.registry.test.jsx。
          { label: '上传制品扫描', path: '/scans/upload' },
          { label: 'SBOM 中心', path: '/sbom' },
          { label: '二进制制品', path: '/binary' },
          // 拓扑是"资产之间是怎么连起来的"，属于看清资产，不属于处置。
          { label: '供应链拓扑', path: '/topology' },
        ],
      },
      // ── 技术评估：围绕资产做技术侧检查 ──
      {
        label: '技术评估',
        icon: <CloudUploadIcon />,
        children: [
          // 单项目扫描 / 扫描历史已合并为该页内的两个 Tab（原先并列在导航里；
          // 批量扫描是伪造数据的假页面，2026-12-15 删除，不再有导航入口）
          { label: '扫描中心', path: '/scans' },
          { label: '工具与引擎', path: '/tools' },
          // 许可证合规看的是组件许可，属技术侧。
          // 注意：许可证策略不是"工具说明页"，而是租户级处置策略配置（允许/告警/禁止 + 模板导入），
          // 除导航与面包屑外没有别的入口，去掉就成孤岛，因此保留。
          { label: '许可证策略', path: '/license-policy' },
          // 各工具的说明页不再逐个占导航行（12 项会把真正的业务页挤下去）：
          // 「工具与引擎」总览页每一行都能点进 /tools/<key>，且带后端引擎 / 结果分块 / 正文的对照表。
        ],
      },
      // ── 管理评估：制度与合规侧 ──
      {
        label: '管理评估',
        icon: <ChecklistIcon />,
        children: [
          { label: '检查表评估', path: '/checklist' },
          { label: '评估作业', path: '/checklist/assessments' },
          { label: '合规中心', path: '/compliance' },
        ],
      },
      // ── 整改与防护：评估完的结论落到处置 ──
      {
        label: '整改与防护',
        icon: <BugReportIcon />,
        children: [
          { label: '风险中心', path: '/risks' },
          { label: '整改计划', path: '/remediation-plans' },
          { label: '复核与复测', path: '/reviews' },
          { label: '复测中心', path: '/retests' },
          { label: '修复建议', path: '/remediation-drafts' },
        ],
      },
      // ── 报告交付 ──
      {
        label: '报告交付',
        icon: <SummarizeIcon />,
        children: [
          { label: '报告中心', path: '/reports' },
          { label: '证据中心', path: '/evidence' },
        ],
      },
    ],
  },

  {
    id: 'capabilities',
    label: '能力中心',
    items: [
      { label: '能力总览', path: '/capabilities', icon: <MemoryIcon />,
        children: [
          { label: '智能体', path: '/capabilities/agent' },
          { label: '知识资产', path: '/capabilities/knowledge' },
          { label: '技能', path: '/capabilities/skills' },
        ] },
    ],
  },
  {
    id: 'platform',
    label: '平台管理',
    adminOnly: true,
    items: [
      { label: 'AI 大模型配置', path: '/ai-config', icon: <SmartToyIcon /> },
      { label: '审计中心', path: '/audit', icon: <HistoryIcon /> },
      { label: '系统设置', path: '/settings', icon: <SettingsIcon /> },
      { label: '角色权限', path: '/system/permissions', icon: <LockIcon /> },
    ],
  },
]
