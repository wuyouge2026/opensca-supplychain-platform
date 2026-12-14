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
 * 保持受控展开——点击父项跳转 + 展开子级；工具子项来自 TOOL_INVENTORY。
 * 与 routes/registry.jsx 的契约由 test/routes.registry.test.jsx 校验。
 */
import DashboardIcon from '@mui/icons-material/Dashboard'
import MemoryIcon from '@mui/icons-material/Memory'
import PeopleIcon from '@mui/icons-material/People'
import Inventory2Icon from '@mui/icons-material/Inventory2'
import CloudUploadIcon from '@mui/icons-material/CloudUpload'
import BuildCircleIcon from '@mui/icons-material/BuildCircle'
import ChecklistIcon from '@mui/icons-material/Checklist'
import PolicyIcon from '@mui/icons-material/Policy'
import BugReportIcon from '@mui/icons-material/BugReport'
import AccountTreeIcon from '@mui/icons-material/AccountTree'
import RateReviewIcon from '@mui/icons-material/RateReview'
import FolderZipIcon from '@mui/icons-material/FolderZip'
import VerifiedIcon from '@mui/icons-material/Verified'
import SummarizeIcon from '@mui/icons-material/Summarize'
import SettingsIcon from '@mui/icons-material/Settings'
import LockIcon from '@mui/icons-material/Lock'
import SmartToyIcon from '@mui/icons-material/SmartToy'
import HistoryIcon from '@mui/icons-material/History'
import { TOOL_INVENTORY } from '../constants/toolInventory'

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
      // 动作项（无 path）：点击打开右侧 Copilot 对话抽屉，不做路由跳转。
      // 单独放在工作台而不是某个业务分区：它是全局工具，不属于安全作业的任何一步。
      // 契约测试 flattenNavPaths 只收集有 path 的项，因此本项不参与「导航全覆盖」校验。
      { label: 'AI 助手', action: 'copilot', icon: <SmartToyIcon /> },
    ],
  },
  {
    id: 'operations',
    label: '安全作业',
    items: [
      // ── 分类 1：项目与客户（建档）──
      {
        label: '项目与客户', icon: <PeopleIcon />,
        children: [
          { label: '客户中心', path: '/customers' },
          { label: '供应商中心', path: '/suppliers' },
        ],
      },
      // ── 分类 2：资产管理 ──
      {
        label: '资产管理', icon: <Inventory2Icon />,
        children: [
          { label: '资产中心', path: '/assets' },
          { label: 'SBOM 中心', path: '/sbom' },
          { label: '二进制制品', path: '/binary' },
        ],
      },
      // ── 分类 3：技术检测（扫描中心可直连，子级受控展开）──
      {
        label: '扫描中心', path: '/scans', icon: <CloudUploadIcon />,
        children: [
          { label: '批量扫描', path: '/scans/batch' },
          { label: '扫描历史', path: '/scans/history' },
        ] },
      {
        label: '工具与引擎', path: '/tools', icon: <BuildCircleIcon />,
        // 有正文的工具（能力卡 / 运维说明）各自一个入口；其余只在总览里列出
        children: TOOL_INVENTORY.filter((item) => (item.nav || '').startsWith('/tools/')).map((item) => ({
          label: item.navLabel || item.name,
          path: item.nav,
        })) },
      // ── 分类 4：管理检测 ──
      {
        label: '检查表评估', path: '/checklist', icon: <ChecklistIcon />,
        children: [{ label: '评估作业', path: '/checklist/assessments' }] },
      { label: '许可证策略', path: '/license-policy', icon: <PolicyIcon /> },
      { label: '合规中心', path: '/compliance', icon: <VerifiedIcon /> },
      // ── 分类 5：风险处置 ──
      { label: '风险中心', path: '/risks', icon: <BugReportIcon /> },
      { label: '供应链拓扑', path: '/topology', icon: <AccountTreeIcon /> },
      {
        label: '复核与复测', path: '/reviews', icon: <RateReviewIcon />,
        children: [{ label: '复测中心', path: '/retests' }] },
      { label: '修复建议草稿', path: '/remediation-drafts', icon: <RateReviewIcon /> },
      // ── 分类 6：报告交付 ──
      { label: '报告中心', path: '/reports', icon: <SummarizeIcon /> },
      { label: '证据中心', path: '/evidence', icon: <FolderZipIcon /> },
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
