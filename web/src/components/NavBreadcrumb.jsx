/**
 * 面包屑：当前路径 → 层级链。
 *
 * 2026-12-08 与导航扁平化重构同步更新：分组节点对齐 navGroups.jsx 的 6 个一级组
 * （概览/供应链检测/风险与处置/交付与证据/资源与配置/系统），去掉旧「项目中心 >
 * 评估与交付 > 技术检测」三层 section 链。
 *
 *   动态段（:id）渲染通用名（如"客户详情"），不额外发请求取名称。
 */
import { useLocation, useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Breadcrumbs from '@mui/material/Breadcrumbs'
import Link from '@mui/material/Link'
import Typography from '@mui/material/Typography'

/** 面包屑节点：path 为空表示纯分组标题（导航里没有对应页面，不可点）。 */
const node = (label, path) => ({ label, path })

// 与 components/navGroups.jsx 保持一致的分组节点
const GROUP_OVERVIEW = node('概览', '/')
const GROUP_DETECT = node('供应链检测')
const GROUP_RISK = node('风险与处置')
const GROUP_DELIVERY = node('交付与证据')
const GROUP_RESOURCE = node('资源与配置')
const SYS = node('系统')

/**
 * 路径映射表。匹配规则：pathname 等于 prefix 或以 `prefix/` 开头，取最长 prefix。
 * `detail` 用于动态段（如 `/customers/12` → "客户详情"）。
 */
const RULES = [
  // ── 概览 ──
  { prefix: '/', trail: [GROUP_OVERVIEW] },

  // ── 供应链检测 ──
  {
    prefix: '/scans/batch',
    trail: [GROUP_DETECT, node('扫描中心', '/scans'), node('批量扫描', '/scans/batch')],
  },
  {
    prefix: '/scans/history',
    trail: [GROUP_DETECT, node('扫描中心', '/scans'), node('扫描历史', '/scans/history')],
  },
  { prefix: '/scans', trail: [GROUP_DETECT, node('扫描中心', '/scans')], detail: '扫描详情' },
  { prefix: '/tools', trail: [GROUP_DETECT, node('工具与引擎', '/tools')], detail: '工具详情' },
  {
    prefix: '/checklist/assessments',
    trail: [GROUP_DETECT, node('检查表评估', '/checklist'), node('评估作业', '/checklist/assessments')],
    detail: '评估作业详情',
  },
  { prefix: '/checklist', trail: [GROUP_DETECT, node('检查表评估', '/checklist')] },

  // ── 风险与处置 ──
  { prefix: '/risks', trail: [GROUP_RISK, node('风险中心', '/risks')], detail: '风险详情' },
  { prefix: '/reviews', trail: [GROUP_RISK, node('复核与复测', '/reviews')], detail: '复核详情' },
  { prefix: '/retests', trail: [GROUP_RISK, node('复测中心', '/retests')], detail: '复测详情' },
  { prefix: '/topology', trail: [GROUP_RISK, node('供应链拓扑', '/topology')] },
  { prefix: '/remediation-drafts', trail: [GROUP_RISK, node('修复建议草稿', '/remediation-drafts')] },
  { prefix: '/license-policy', trail: [GROUP_RISK, node('许可证策略', '/license-policy')] },

  // ── 交付与证据 ──
  { prefix: '/reports', trail: [GROUP_DELIVERY, node('报告中心', '/reports')], detail: '报告预览' },
  { prefix: '/evidence', trail: [GROUP_DELIVERY, node('证据中心', '/evidence')] },
  { prefix: '/compliance', trail: [GROUP_DELIVERY, node('合规中心', '/compliance')], detail: '控制项详情' },

  // ── 资源与配置 ──
  { prefix: '/projects', trail: [GROUP_RESOURCE, node('项目中心', '/projects')], detail: '项目详情' },
  { prefix: '/customers', trail: [GROUP_RESOURCE, node('客户中心', '/customers')], detail: '客户详情' },
  { prefix: '/suppliers', trail: [GROUP_RESOURCE, node('供应商中心', '/suppliers')], detail: '供应商详情' },
  { prefix: '/sbom', trail: [GROUP_RESOURCE, node('SBOM 中心', '/sbom')], detail: 'SBOM 详情' },
  { prefix: '/binary', trail: [GROUP_RESOURCE, node('二进制制品', '/binary')] },
  { prefix: '/assets', trail: [GROUP_RESOURCE, node('资产中心', '/assets')], detail: '资产详情' },

  // ── 系统 ──
  { prefix: '/ai-config', trail: [SYS, node('AI 大模型配置', '/ai-config')] },
  { prefix: '/audit', trail: [SYS, node('审计中心', '/audit')] },
  { prefix: '/settings', trail: [SYS, node('系统设置', '/settings')] },
]

/**
 * 解析路径 → 面包屑链。
 *
 * 注意 detail 字段只在**精确等于 prefix** 时生效——`/scans/12` 命中 `/scans` 的
 * 前缀但不是页面本体，不该显示"扫描详情"这种通用名（它来自旧实现的动态段约定，
 * 实际详情页有自己的标题）。仅当路径正好是列表页时才显示 detail 名。
 *
 * @param {string} pathname 当前路径（不含 query）
 * @returns {{label: string, path?: string}[]} 链；无匹配返回空数组
 */
export function resolveCrumbs(pathname) {
  if (!pathname) return []
  // 最长 prefix 优先：/scans/batch 先于 /scans
  const sorted = [...RULES].sort((a, b) => b.prefix.length - a.prefix.length)
  const rule = sorted.find((r) => pathname === r.prefix || pathname.startsWith(r.prefix + '/'))
  if (!rule) return []
  const crumbs = [...rule.trail]
  return crumbs
}

export default function NavBreadcrumb() {
  const location = useLocation()
  const navigate = useNavigate()
  const crumbs = resolveCrumbs(location.pathname)

  // 浅层页面（仪表板、单一层级入口）不显示：没有可回跳的上层
  if (crumbs.length < 2) return null

  const lastIndex = crumbs.length - 1

  return (
    <Box sx={{ px: { xs: 2, md: 3 }, pt: { xs: 1, md: 1.5 } }}>
      <Breadcrumbs
        aria-label="面包屑"
        data-testid="nav-breadcrumb"
        separator="/"
        sx={{
          '& .MuiBreadcrumbs-separator': { mx: 0.75, color: 'text.disabled', fontSize: 12 },
        }}
      >
        {crumbs.map((crumb, index) => {
          const isLast = index === lastIndex
          if (isLast) {
            return (
              <Typography
                key={`${crumb.label}-${index}`}
                aria-current="page"
                sx={{ fontSize: 12, fontWeight: 600, color: 'text.primary' }}
              >
                {crumb.label}
              </Typography>
            )
          }
          if (!crumb.path) {
            return (
              <Typography
                key={`${crumb.label}-${index}`}
                sx={{ fontSize: 12, color: 'text.secondary' }}
              >
                {crumb.label}
              </Typography>
            )
          }
          return (
            <Link
              key={`${crumb.label}-${index}`}
              href={`#${crumb.path}`}
              onClick={(event) => {
                event.preventDefault()
                navigate(crumb.path)
              }}
              sx={{ fontSize: 12, color: 'text.secondary', textDecoration: 'none', '&:hover': { color: 'primary.main' } }}
            >
              {crumb.label}
            </Link>
          )
        })}
      </Breadcrumbs>
    </Box>
  )
}