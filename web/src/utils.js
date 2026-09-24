// ============================================================
// QAXD 设计系统色 — OpenSCA Supply Chain Security Platform
// ============================================================
// 色表**不再在本文件重复维护**：统一从 ./design-tokens（QAXD token）派生，
// 否则同一个语义（如“危险”）会在 tokens 与 utils 两处各写一份、再逐渐走偏。
import { Risk, Status } from './design-tokens'

// ---- Brand Colors ----
export const COLORS = {
  primary: '#2D6BE6',
  success: '#339900',
  warning: '#FF8000',
  danger: '#FF3333',
  info: '#2D6BE6',
  // Backgrounds
  bgLight: '#F2F2F2',
  bgDark: '#131E2C',
  cardLight: '#FFFFFF',
  cardDark: '#1D2939',
  // Text
  textPrimary: '#333333',
  textSecondary: '#666666',
  textTertiary: '#999999',
  border: '#E6E6E6',
}

// ---- Risk Level Colors（QAXD）----
export const RISK_COLORS = {
  critical: Risk.critical,
  high: Risk.high,
  medium: Risk.medium,
  low: Risk.low,
  info: Risk.info,
  none: Risk.none,
}

// ---- Status Colors（QAXD；键名保持原有 snake_case，避免影响调用方）----
export const STATUS_COLORS = {
  pending: Status.pending,
  confirmed: Status.confirmed,
  remediating: Status.remediating,
  retested: Status.retested,
  closed: Status.closed,
  open: Status.open,
  in_review: Status.inReview,
  resolved: Status.resolved,
  false_positive: Status.falsePositive,
  accepted: Status.accepted,
}

// ---- Severity labels (backward compatible) ----
export const severityLabel = {
  critical: '极危', high: '高危', medium: '中危',
  low: '低危', safe: '安全', none: '安全'
}

export const severityColor = {
  critical: '#E62D2D', high: '#FF8000', medium: '#FF8000',
  low: '#339900', safe: '#339900', none: '#339900'
}

export const severityBg = {
  critical: 'rgba(255, 51, 51, 0.10)', high: 'rgba(255, 128, 0, 0.10)', medium: 'rgba(255, 128, 0, 0.10)',
  low: 'rgba(51, 153, 0, 0.10)', safe: 'rgba(51, 153, 0, 0.10)', none: 'rgba(51, 153, 0, 0.10)'
}

// ---- Scan status ----
export const scanStatusLabel = {
  pending: '等待中', running: '扫描中', completed: '已完成', failed: '失败'
}

export const scanStatusColor = {
  pending: '#999999', running: '#2D6BE6', completed: '#339900', failed: '#FF3333'
}

// ---- Rule categories ----
export const ruleCategoryLabel = {
  vulnerability: '漏洞', malicious: '恶意包', source_risk: '来源风险',
  version_policy: '版本策略', license: '许可证', dast: 'DAST动态扫描',
  compliance: '合规检查', lifecycle: '生命周期', code_quality: '代码质量',
  // 引擎级类别（此前缺映射，页面会直接显示英文键）
  secret: '敏感信息', provenance: '来源证明', cicd: 'CI/CD 工作流'
}

export const ruleCategoryColor = {
  vulnerability: '#FF3333', malicious: '#FF8000', source_risk: '#3377FF',
  version_policy: '#2D6BE6', license: '#339900', dast: '#3377FF',
  compliance: '#FF3333', lifecycle: '#FF8000', code_quality: '#999999'
}

// 引擎清单已统一到 constants/toolInventory.js
//
// 原来这里有一份 engineInfo（7 项），只被已废弃的 pages/Engines.jsx 用：它多出 Nuclei / ZAP，
// 又缺 guarddog / provenance / iast 等，与后端 supported_engines 及结果分块都对不上，
// 属第四份“各写一份”的清单，已随旧页一并删除。

export const reportTemplateLabel = {
  default: '通用模板', evaluation: '评估专用（含可达性/合规/SBOM）'
}

export const llmEndpointLabel = {
  deepseek: 'DeepSeek API', openai: 'OpenAI API'
}

// ---- Helpers ----
export function formatScore(score) {
  if (score == null) return '--'
  return Math.round(score)
}

export function formatBytes(bytes) {
  if (bytes == null || Number.isNaN(Number(bytes))) return '--'
  const value = Number(bytes)
  if (value === 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  const index = Math.min(Math.floor(Math.log(value) / Math.log(1024)), units.length - 1)
  return `${(value / Math.pow(1024, index)).toFixed(index === 0 ? 0 : 1)} ${units[index]}`
}

export function getLevelFromScore(score) {
  if (score == null) return 'none'
  if (score >= 90) return 'safe'
  if (score >= 75) return 'low'
  if (score >= 60) return 'medium'
  if (score >= 40) return 'high'
  return 'critical'
}

/** Get risk color config by level string */
export function getRiskColor(level) {
  return RISK_COLORS[level] || RISK_COLORS.none
}

/** Get status color config by status string */
export function getStatusColor(status) {
  return STATUS_COLORS[status] || { text: '#999999', bg: '#F2F2F2', label: status }
}

/** Format datetime */
export function formatDateTime(isoStr) {
  if (!isoStr) return '--'
  try {
    const d = new Date(isoStr)
    return d.toLocaleDateString('zh-CN') + ' ' + d.toLocaleTimeString('zh-CN', { hour: '2-digit', minute: '2-digit' })
  } catch { return isoStr }
}

// ---- 导出辅助 ----

/**
 * CSV 单元格转义：含逗号/引号/换行的内容必须加引号，引号本身双写。
 *
 * @param value 任意值
 * @returns 可直接拼进 CSV 的字符串
 */
export function escapeCsvCell(value) {
  const text = value === null || value === undefined ? '' : String(value)
  return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text
}

/**
 * 把表格数据导出成 CSV 文件并触发浏览器下载。
 *
 * 为什么在前端生成：这些导出（资产、风险、审计日志）的取数接口已经返回了完整列表，
 * 为了导出再开一组后端接口属于重复建设；前端拼 CSV 既省接口也不会有取数不一致。
 * 前缀 BOM 是为了让 Excel 正确识别 UTF-8 中文。
 *
 * @param filename 下载文件名（含 .csv）
 * @param headers 表头数组
 * @param rows 二维数组数据
 */
export function exportCsv(filename, headers, rows) {
  const lines = [headers, ...rows].map((row) => row.map(escapeCsvCell).join(','))
  const csv = '\uFEFF' + lines.join('\r\n')
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  link.remove()
  URL.revokeObjectURL(url)
}