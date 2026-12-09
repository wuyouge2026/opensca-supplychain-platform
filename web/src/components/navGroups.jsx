/**
 * 左侧导航分组（2026-12-08 按评估业务流重排）。
 *
 * 业务流（用户确认）：先建客户信息，以客户为中心开展检查工作：
 *   ① 客户与项目（建档）
 *   ② 资产梳理（目标系统资产盘点，手工录入 + 扫描自动同步两向）
 *   ③ 技术检测（SCA 扫描、工具引擎）
 *   ④ 管理检测（检查表评估、许可证/合规核查）
 *   ⑤ 风险处置（风险复核/复测/整改、拓扑）
 *   ⑥ 报告交付（报告/证据）
 * 外加常驻入口：仪表板（跨阶段总览）与系统（ADMIN）。
 *
 * 每个阶段一个一级组，层级一律 2 层（组→项/子级），任何页面 ≤2 次点击。
 * 与 routes/registry.jsx 的契约由 test/routes.registry.test.jsx 校验：
 * 导航路径必须能被路由接住，静态页面必须有导航入口（除显式 nav:false）。
 */
import DashboardIcon from '@mui/icons-material/Dashboard'
import PeopleIcon from '@mui/icons-material/People'
import Inventory2Icon from '@mui/icons-material/Inventory2'
import CloudUploadIcon from '@mui/icons-material/CloudUpload'
import BuildCircleIcon from '@mui/icons-material/BuildCircle'
import ChecklistIcon from '@mui/icons-material/Checklist'
import PolicyIcon from '@mui/icons-material/Policy'
import BugReportIcon from '@mui/icons-material/BugReport'
import AccountTreeIcon from '@mui/icons-material/AccountTree'
import RateReviewIcon from '@mui/icons-material/RateReview'
import DescriptionIcon from '@mui/icons-material/Description'
import FolderZipIcon from '@mui/icons-material/FolderZip'
import VerifiedIcon from '@mui/icons-material/Verified'
import SummarizeIcon from '@mui/icons-material/Summarize'
import SettingsIcon from '@mui/icons-material/Settings'
import SmartToyIcon from '@mui/icons-material/SmartToy'
import HistoryIcon from '@mui/icons-material/History'
import { TOOL_INVENTORY } from '../constants/toolInventory'

export const navGroups = [
  {
    // 总览（仪表板）置顶：登录落地页 + 跨阶段总览，符合导航位置惯例
    label: '总览',
    icon: <DashboardIcon />,
    items: [
      { label: '仪表板', path: '/', icon: <DashboardIcon /> },
    ],
  },
  {
    // ① 建档：客户为中心的起点
    label: '客户与项目',
    icon: <PeopleIcon />,
    items: [
      { label: '客户中心', path: '/customers', icon: <PeopleIcon /> },
      { label: '项目中心', path: '/projects', icon: <DashboardIcon /> },
      { label: '供应商中心', path: '/suppliers', icon: <PeopleIcon /> },
    ],
  },
  {
    // ② 资产梳理：目标系统资产盘点（手工录入；扫描完成后组件自动同步入库）
    label: '资产梳理',
    icon: <Inventory2Icon />,
    items: [
      { label: '资产中心', path: '/assets', icon: <Inventory2Icon /> },
      { label: 'SBOM 中心', path: '/sbom', icon: <DescriptionIcon /> },
      { label: '二进制制品', path: '/binary', icon: <Inventory2Icon /> },
    ],
  },
  {
    // ③ 技术检测：SCA 扫描与引擎
    label: '技术检测',
    icon: <CloudUploadIcon />,
    items: [
      { label: '扫描中心', path: '/scans', icon: <CloudUploadIcon />,
        children: [
          { label: '批量扫描', path: '/scans/batch' },
          { label: '扫描历史', path: '/scans/history' },
        ] },
      { label: '工具与引擎', path: '/tools', icon: <BuildCircleIcon />,
        // 有正文的工具（能力卡 / 运维说明）各自一个入口；其余只在总览里列出
        children: TOOL_INVENTORY.filter((item) => (item.nav || '').startsWith('/tools/')).map((item) => ({
          label: item.navLabel || item.name,
          path: item.nav,
        })) },
    ],
  },
  {
    // ④ 管理检测：检查表评估 + 政策核查
    label: '管理检测',
    icon: <ChecklistIcon />,
    items: [
      { label: '检查表评估', path: '/checklist', icon: <ChecklistIcon />,
        children: [{ label: '评估作业', path: '/checklist/assessments' }] },
      { label: '许可证策略', path: '/license-policy', icon: <PolicyIcon /> },
      { label: '合规中心', path: '/compliance', icon: <VerifiedIcon /> },
    ],
  },
  {
    // ⑤ 风险处置：技术+管理检测的产出在此闭环
    label: '风险处置',
    icon: <BugReportIcon />,
    items: [
      { label: '风险中心', path: '/risks', icon: <BugReportIcon /> },
      { label: '供应链拓扑', path: '/topology', icon: <AccountTreeIcon /> },
      { label: '复核与复测', path: '/reviews', icon: <RateReviewIcon />,
        children: [{ label: '复测中心', path: '/retests' }] },
      { label: '修复建议草稿', path: '/remediation-drafts', icon: <RateReviewIcon /> },
    ],
  },
  {
    // ⑥ 报告交付
    label: '报告交付',
    icon: <SummarizeIcon />,
    items: [
      { label: '报告中心', path: '/reports', icon: <SummarizeIcon /> },
      { label: '证据中心', path: '/evidence', icon: <FolderZipIcon /> },
    ],
  },
  {
    label: '系统', adminOnly: true, icon: <SettingsIcon />,
    items: [
      { label: 'AI 大模型配置', path: '/ai-config', icon: <SmartToyIcon /> },
      { label: '审计中心', path: '/audit', icon: <HistoryIcon /> },
      { label: '系统设置', path: '/settings', icon: <SettingsIcon /> },
    ],
  },
]
