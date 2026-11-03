import React from 'react'
import { Link as RouterLink, useLocation } from 'react-router-dom'
import Breadcrumbs from '@mui/material/Breadcrumbs'
import Link from '@mui/material/Link'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'

/**
 * 全局导航面包屑（plan.md R3）。
 *
 * <p>左侧导航是"流程式四级结构"（客户中心 → 项目中心 → 评估与交付 → 检测与工具 → 页面），
 * 层级越深越容易丢位置感，且"项目中心"既是组名也是页面名。这里在内容区顶部给出一条
 * 与导航结构一致的层级链：组名（不可点）→ 页面名（可点回列表）→ 当前页（不可点）。
 *
 * <p>设计约束：
 * <ul>
 *   <li>路由零改动：本组件只按 pathname 最长前缀匹配静态映射表，不参与路由；</li>
 *   <li>纯展示：不替代页面内返回按钮，样式弱化（小字号、次要色）；</li>
 *   <li>浅层页面（链长 &lt; 2，如仪表板）不渲染，避免占位；</li>
 *   <li>动态段（:id）渲染通用名（如"客户详情"），不额外发请求取名称。</li>
 * </ul>
 */

/** 面包屑节点：path 为空表示纯分组标题（导航里没有对应页面，不可点）。 */
const node = (label, path) => ({ label, path })

// 与 Layout.jsx 的 navGroups 保持一致的分组节点
const GROUP_CUSTOMER = node('客户中心', '/customers')
const GROUP_PROJECT = node('项目中心', '/projects')
const SEC_DELIVERY = node('评估与交付')
const SEC_TOOLS = node('检测与工具')
const SEC_RISK = node('风险与处置')
const SYS = node('系统')

/**
 * 路径映射表。匹配规则：pathname 等于 prefix 或以 `prefix/` 开头，取最长 prefix。
 * `detail` 用于动态段（如 `/customers/12` → "客户详情"）。
 */
const RULES = [
  // ── 客户中心 ──
  { prefix: '/customers', trail: [GROUP_CUSTOMER], detail: '客户详情' },

  // ── 项目中心 ──
  { prefix: '/projects', trail: [GROUP_PROJECT], detail: '项目详情' },

  // ── 评估与交付 ──
  {
    prefix: '/checklist/assessments',
    trail: [GROUP_PROJECT, SEC_DELIVERY, node('检查表评估', '/checklist'), node('评估作业', '/checklist/assessments')],
    detail: '评估作业详情',
  },
  { prefix: '/checklist', trail: [GROUP_PROJECT, SEC_DELIVERY, node('检查表评估', '/checklist')] },
  { prefix: '/reports', trail: [GROUP_PROJECT, SEC_DELIVERY, node('报告中心', '/reports')], detail: '报告预览' },
  { prefix: '/evidence', trail: [GROUP_PROJECT, SEC_DELIVERY, node('证据中心', '/evidence')] },
  { prefix: '/compliance', trail: [GROUP_PROJECT, SEC_DELIVERY, node('合规中心', '/compliance')], detail: '控制项详情' },
  { prefix: '/license-policy', trail: [GROUP_PROJECT, SEC_DELIVERY, node('许可证策略', '/license-policy')] },

  // ── 检测与工具 ──
  {
    prefix: '/scans/batch',
    trail: [GROUP_PROJECT, SEC_TOOLS, node('扫描中心', '/scans'), node('批量扫描', '/scans/batch')],
  },
  {
    prefix: '/scans/history',
    trail: [GROUP_PROJECT, SEC_TOOLS, node('扫描中心', '/scans'), node('扫描历史', '/scans/history')],
  },
  { prefix: '/scans', trail: [GROUP_PROJECT, SEC_TOOLS, node('扫描中心', '/scans')], detail: '扫描详情' },
  { prefix: '/tools', trail: [GROUP_PROJECT, SEC_TOOLS, node('工具与引擎', '/tools')], detail: '工具详情' },

  // ── 风险与处置 ──
  { prefix: '/risks', trail: [GROUP_PROJECT, SEC_RISK, node('风险中心', '/risks')], detail: '风险详情' },
  { prefix: '/reviews', trail: [GROUP_PROJECT, SEC_RISK, node('复核与复测', '/reviews')], detail: '复核详情' },
  { prefix: '/retests', trail: [GROUP_PROJECT, SEC_RISK, node('复测中心', '/retests')], detail: '复测详情' },
  { prefix: '/topology', trail: [GROUP_PROJECT, SEC_RISK, node('供应链拓扑', '/topology')] },
  { prefix: '/remediation-drafts', trail: [GROUP_PROJECT, SEC_RISK, node('修复建议草稿', '/remediation-drafts')] },

  // ── 客户中心组内的其它页面（与导航一级项同名，便于辨识归属） ──
  { prefix: '/suppliers', trail: [GROUP_CUSTOMER, node('供应商中心', '/suppliers')], detail: '供应商详情' },
  { prefix: '/sbom', trail: [GROUP_CUSTOMER, node('SBOM 中心', '/sbom')], detail: 'SBOM 详情' },
  { prefix: '/binary', trail: [GROUP_CUSTOMER, node('二进制制品', '/binary')] },
  { prefix: '/assets', trail: [GROUP_CUSTOMER, node('资产中心', '/assets')], detail: '资产详情' },

  // ── 系统 ──
  { prefix: '/ai-config', trail: [SYS, node('AI 大模型配置', '/ai-config')] },
  { prefix: '/audit', trail: [SYS, node('审计中心', '/audit')] },
  { prefix: '/settings', trail: [SYS, node('系统设置', '/settings')] },
]

/**
 * 解析路径 → 面包屑链。
 *
 * @param {string} pathname 当前路径（不含 query）
 * @returns {{label: string, path?: string}[]} 链；无匹配返回空数组
 */
export function resolveCrumbs(pathname) {
  const path = (pathname || '/').replace(/\/+$/, '') || '/'
  let best = null
  for (const rule of RULES) {
    const hit = path === rule.prefix || path.startsWith(rule.prefix + '/')
    if (!hit) continue
    if (!best || rule.prefix.length > best.prefix.length) best = rule
  }
  if (!best) return []

  const crumbs = [...best.trail]
  if (path !== best.prefix) crumbs.push(node(best.detail || '详情'))
  return crumbs
}

export default function NavBreadcrumb() {
  const location = useLocation()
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
              component={RouterLink}
              to={crumb.path}
              underline="hover"
              sx={{ fontSize: 12, color: 'text.secondary' }}
            >
              {crumb.label}
            </Link>
          )
        })}
      </Breadcrumbs>
    </Box>
  )
}
