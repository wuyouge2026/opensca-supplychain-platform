// ============================================================
// Figma Design System — OpenSCA Supply Chain Security Platform
// ============================================================

// ---- Brand Colors ----
export const COLORS = {
  primary: '#1677FF',
  success: '#52C41A',
  warning: '#FA8C16',
  danger: '#F5222D',
  info: '#13C2C2',
  // Backgrounds
  bgLight: '#f5f7fa',
  bgDark: '#0f172a',
  cardLight: '#ffffff',
  cardDark: '#1e293b',
  // Text
  textPrimary: '#1f2937',
  textSecondary: '#6b7280',
  textTertiary: '#9ca3af',
  border: '#e5e7eb',
}

// ---- Risk Level Colors (Figma spec) ----
export const RISK_COLORS = {
  critical: { text: '#A8071A', bg: '#fff1f0', border: '#ffa39e' },
  high:     { text: '#CF1322', bg: '#fff2f0', border: '#ffbb96' },
  medium:   { text: '#FA8C16', bg: '#fff7e6', border: '#ffd591' },
  low:      { text: '#52C41A', bg: '#f6ffed', border: '#b7eb8f' },
  info:     { text: '#1677FF', bg: '#e6f7ff', border: '#91d5ff' },
  none:     { text: '#8c8c8c', bg: '#f5f5f5', border: '#d9d9d9' },
}

// ---- Status Colors (Figma spec) ----
export const STATUS_COLORS = {
  pending:      { text: '#8C8C8C', bg: '#f5f5f5', label: '待处理' },
  confirmed:    { text: '#1677FF', bg: '#e6f7ff', label: '已确认' },
  remediating:  { text: '#FA8C16', bg: '#fff7e6', label: '整改中' },
  retested:     { text: '#52C41A', bg: '#f6ffed', label: '已复测' },
  closed:       { text: '#237804', bg: '#f6ffed', label: '已关闭' },
  open:         { text: '#CF1322', bg: '#fff2f0', label: '待确认' },
  in_review:    { text: '#1677FF', bg: '#e6f7ff', label: '复核中' },
  resolved:     { text: '#52C41A', bg: '#f6ffed', label: '已解决' },
  false_positive: { text: '#8C8C8C', bg: '#f5f5f5', label: '误报' },
  accepted:     { text: '#FA8C16', bg: '#fff7e6', label: '已接受' },
  // 后端 finding.status 真实枚举（大写入库，前端归一为小写展示）：
  fixed:        { text: '#237804', bg: '#f6ffed', label: '已修复' },
  wont_fix:     { text: '#FA8C16', bg: '#fff7e6', label: '不修复' },
  retesting:    { text: '#1677FF', bg: '#e6f7ff', label: '复测中' },
}

// ---- Severity labels (backward compatible) ----
export const severityLabel = {
  critical: '极危', high: '高危', medium: '中危',
  low: '低危', safe: '安全', none: '安全'
}

export const severityColor = {
  critical: '#CF1322', high: '#FA8C16', medium: '#FA8C16',
  low: '#52C41A', safe: '#52C41A', none: '#52C41A'
}

export const severityBg = {
  critical: '#fff1f0', high: '#fff7e6', medium: '#fff7e6',
  low: '#f6ffed', safe: '#f6ffed', none: '#f6ffed'
}

// ---- Scan status ----
export const scanStatusLabel = {
  pending: '等待中', running: '扫描中', completed: '已完成', failed: '失败'
}

export const scanStatusColor = {
  pending: '#8C8C8C', running: '#1677FF', completed: '#52C41A', failed: '#F5222D'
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
  vulnerability: '#F5222D', malicious: '#FA8C16', source_risk: '#13C2C2',
  version_policy: '#1677FF', license: '#52C41A', dast: '#722ed1',
  compliance: '#eb2f96', lifecycle: '#faad14', code_quality: '#8c8c8c'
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
  return STATUS_COLORS[status] || { text: '#8C8C8C', bg: '#f5f5f5', label: status }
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