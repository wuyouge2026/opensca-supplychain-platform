/**
 * 面包屑：当前路径 → 层级链。
 *
 * 2026-12-12 与导航 4 大分区对齐：工作台 / 安全作业 / 能力中心 / 平台管理。
 * 安全作业内的业务流（建档→资产→技术检测→管理检测→风险→报告）由链上的
 * 页面节点体现，不再作为独立分组标题——与侧栏分区结构一一对应。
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

// 与 components/navGroups.jsx 的 4 大分区保持一致
const G_WORKSPACE = node('工作台', '/')
const G_OPERATIONS = node('安全作业')
const G_CAPABILITIES = node('能力中心')
const G_PLATFORM = node('平台管理')

/**
 * 路径映射表。匹配规则：pathname 等于 prefix 或以 `prefix/` 开头，取最长 prefix。
 * `detail` 用于动态段（如 `/customers/12` → "客户详情"）。
 */
const RULES = [
  // ── 工作台 ──
  { prefix: '/', trail: [G_WORKSPACE] },

  // ── 安全作业：建档 ──
  { prefix: '/customers', trail: [G_OPERATIONS, node('客户中心', '/customers')], detail: '客户详情' },
  { prefix: '/projects', trail: [G_OPERATIONS, node('项目中心', '/projects')], detail: '项目详情' },
  { prefix: '/suppliers', trail: [G_OPERATIONS, node('供应商中心', '/suppliers')], detail: '供应商详情' },

  // ── 安全作业：资产梳理 ──
  { prefix: '/assets', trail: [G_OPERATIONS, node('资产中心', '/assets')], detail: '资产详情' },
  { prefix: '/sbom', trail: [G_OPERATIONS, node('SBOM 中心', '/sbom')], detail: 'SBOM 详情' },
  { prefix: '/binary', trail: [G_OPERATIONS, node('二进制制品', '/binary')] },

  // ── 安全作业：技术检测 ──
  {
    prefix: '/scans/batch',
    trail: [G_OPERATIONS, node('扫描中心', '/scans'), node('批量扫描', '/scans/batch')],
  },
  {
    prefix: '/scans/history',
    trail: [G_OPERATIONS, node('扫描中心', '/scans'), node('扫描历史', '/scans/history')],
  },
  { prefix: '/scans', trail: [G_OPERATIONS, node('扫描中心', '/scans')], detail: '扫描详情' },
  { prefix: '/tools', trail: [G_OPERATIONS, node('工具与引擎', '/tools')], detail: '工具详情' },

  // ── 安全作业：管理检测 ──
  {
    prefix: '/checklist/assessments',
    trail: [G_OPERATIONS, node('检查表评估', '/checklist'), node('评估作业', '/checklist/assessments')],
    detail: '评估作业详情',
  },
  { prefix: '/checklist', trail: [G_OPERATIONS, node('检查表评估', '/checklist')] },
  { prefix: '/license-policy', trail: [G_OPERATIONS, node('许可证策略', '/license-policy')] },
  { prefix: '/compliance', trail: [G_OPERATIONS, node('合规中心', '/compliance')], detail: '控制项详情' },

  // ── 安全作业：风险处置 ──
  { prefix: '/risks', trail: [G_OPERATIONS, node('风险中心', '/risks')], detail: '风险详情' },
  { prefix: '/reviews', trail: [G_OPERATIONS, node('复核与复测', '/reviews')], detail: '复核详情' },
  { prefix: '/retests', trail: [G_OPERATIONS, node('复测中心', '/retests')], detail: '复测详情' },
  { prefix: '/topology', trail: [G_OPERATIONS, node('供应链拓扑', '/topology')] },
  { prefix: '/remediation-drafts', trail: [G_OPERATIONS, node('修复建议草稿', '/remediation-drafts')] },

  // ── 安全作业：报告交付 ──
  { prefix: '/reports', trail: [G_OPERATIONS, node('报告中心', '/reports')], detail: '报告预览' },
  { prefix: '/evidence', trail: [G_OPERATIONS, node('证据中心', '/evidence')] },

  // ── 能力中心 ──
  { prefix: '/capabilities/agent', trail: [G_CAPABILITIES, node('能力总览', '/capabilities'), node('智能体', '/capabilities/agent')] },
  { prefix: '/capabilities/knowledge', trail: [G_CAPABILITIES, node('能力总览', '/capabilities'), node('知识资产', '/capabilities/knowledge')] },
  { prefix: '/capabilities/skills', trail: [G_CAPABILITIES, node('能力总览', '/capabilities'), node('技能', '/capabilities/skills')] },
  { prefix: '/capabilities', trail: [G_CAPABILITIES, node('能力总览', '/capabilities')] },

  // ── 平台管理 ──
  { prefix: '/ai-config', trail: [G_PLATFORM, node('AI 大模型配置', '/ai-config')] },
  { prefix: '/audit', trail: [G_PLATFORM, node('审计中心', '/audit')] },
  { prefix: '/settings', trail: [G_PLATFORM, node('系统设置', '/settings')] },
]

/**
 * 解析路径 → 面包屑链。
 *
 * @param {string} pathname 当前路径（不含 query）
 * @returns {{label: string, path?: string}[]} 链；无匹配返回空数组
 */
export function resolveCrumbs(pathname) {
  if (!pathname) return []
  // 最长 prefix 优先：/scans/batch 先于 /scans
  const sorted = [...RULES].sort((a, b) => b.prefix.length - a.prefix.length)
  const rule = sorted.find((r) => pathname === r.prefix || pathname.startsWith(r.prefix + '/'))
  return rule ? [...rule.trail] : []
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
