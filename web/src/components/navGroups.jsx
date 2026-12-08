/**
 * 左侧导航分组（2026-12-08 扁平化重构）。
 *
 * 为什么拍平：原结构「客户中心 → 项目中心 → 评估与交付 → 技术检测 → 扫描中心 →
 * 扫描历史」最深 5 层 section 嵌套，且 2026-11-04 起改为纯手动展开——高频页面
 * （扫描/风险/报告）被埋在第 3-4 层，新用户必须逐层点击才能找到。参考
 * CyberStrikeAI 导航（最多 2 层）后拍平为 6 个一级组：任何页面 ≤2 次点击。
 *
 * 与 routes/registry.jsx 的契约由 test/routes.registry.test.jsx 校验：
 * 导航里每个路径必须能被某条路由接住（防 404），静态页面必须有导航入口
 * （除非显式 nav:false）。
 */
import PeopleIcon from '@mui/icons-material/People'
import DashboardIcon from '@mui/icons-material/Dashboard'
import CloudUploadIcon from '@mui/icons-material/CloudUpload'
import BuildCircleIcon from '@mui/icons-material/BuildCircle'
import AssessmentIcon from '@mui/icons-material/Assessment'
import VerifiedIcon from '@mui/icons-material/Verified'
import GavelIcon from '@mui/icons-material/Gavel'
import WarningAmberIcon from '@mui/icons-material/WarningAmber'
import AccountTreeIcon from '@mui/icons-material/AccountTree'
import RateReviewIcon from '@mui/icons-material/RateReview'
import FolderZipIcon from '@mui/icons-material/FolderZip'
import DescriptionIcon from '@mui/icons-material/Description'
import Inventory2Icon from '@mui/icons-material/Inventory2'
import SettingsIcon from '@mui/icons-material/Settings'
import SmartToyIcon from '@mui/icons-material/SmartToy'
import HistoryIcon from '@mui/icons-material/History'
import { TOOL_INVENTORY } from '../constants/toolInventory'

export const navGroups = [
  {
    // 高频入口直接放顶层（0 次展开），不再埋进组里
    label: '概览',
    icon: <DashboardIcon />,
    items: [
      { label: '仪表板', path: '/', icon: <DashboardIcon /> },
    ],
  },
  {
    // 日常最高频：扫描与检测工具
    label: '供应链检测',
    icon: <CloudUploadIcon />,
    items: [
      { label: '扫描中心', path: '/scans', icon: <CloudUploadIcon />,
        children: [
          { label: '批量扫描', path: '/scans/batch' },
          { label: '扫描历史', path: '/scans/history' },
        ] },
      { label: '检查表评估', path: '/checklist', icon: <AssessmentIcon />,
        children: [{ label: '评估作业', path: '/checklist/assessments' }] },
      { label: '工具与引擎', path: '/tools', icon: <BuildCircleIcon />,
        // 有正文的工具（能力卡 / 运维说明）各自一个入口；其余只在总览里列出
        children: TOOL_INVENTORY.filter((item) => (item.nav || '').startsWith('/tools/')).map((item) => ({
          label: item.navLabel || item.name,
          path: item.nav,
        })) },
    ],
  },
  {
    // 发现→处置的闭环
    label: '风险与处置',
    icon: <WarningAmberIcon />,
    items: [
      { label: '风险中心', path: '/risks', icon: <WarningAmberIcon /> },
      { label: '供应链拓扑', path: '/topology', icon: <AccountTreeIcon /> },
      { label: '复核与复测', path: '/reviews', icon: <RateReviewIcon />,
        children: [{ label: '复测中心', path: '/retests' }] },
      { label: '修复建议草稿', path: '/remediation-drafts', icon: <RateReviewIcon /> },
      { label: '许可证策略', path: '/license-policy', icon: <GavelIcon /> },
    ],
  },
  {
    label: '交付与证据',
    icon: <AssessmentIcon />,
    items: [
      { label: '报告中心', path: '/reports', icon: <AssessmentIcon /> },
      { label: '证据中心', path: '/evidence', icon: <FolderZipIcon /> },
      { label: '合规中心', path: '/compliance', icon: <VerifiedIcon /> },
    ],
  },
  {
    // 数据来源侧：客户/项目/SBOM/资产
    label: '资源与配置',
    icon: <PeopleIcon />,
    items: [
      { label: '项目中心', path: '/projects', icon: <DashboardIcon /> },
      { label: '客户中心', path: '/customers', icon: <PeopleIcon /> },
      { label: '供应商中心', path: '/suppliers', icon: <PeopleIcon /> },
      { label: 'SBOM 中心', path: '/sbom', icon: <DescriptionIcon /> },
      { label: '二进制制品', path: '/binary', icon: <Inventory2Icon /> },
      { label: '资产中心', path: '/assets', icon: <Inventory2Icon /> },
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
