export const severityLabel = {
  critical: '极危', high: '高危', medium: '中危',
  low: '低危', safe: '安全', none: '安全'
}

export const severityColor = {
  critical: '#dc2626', high: '#f97316', medium: '#eab308',
  low: '#22c55e', safe: '#16a34a', none: '#16a34a'
}

export const severityBg = {
  critical: '#fef2f2', high: '#fff7ed', medium: '#fefce8',
  low: '#f0fdf4', safe: '#f0fdf4', none: '#f0fdf4'
}

export const scanStatusLabel = {
  pending: '等待中', running: '扫描中', completed: '已完成', failed: '失败'
}

export const scanStatusColor = {
  pending: '#9e9e9e', running: '#2563eb', completed: '#16a34a', failed: '#dc2626'
}

export const ruleCategoryLabel = {
  vulnerability: '漏洞', malicious: '恶意包', source_risk: '来源风险',
  version_policy: '版本策略', license: '许可证'
}

export const ruleCategoryColor = {
  vulnerability: '#ef4444', malicious: '#f97316', source_risk: '#8b5cf6',
  version_policy: '#06b6d4', license: '#10b981'
}

export const matchTypeLabel = {
  component_name: '组件名', vendor: '厂商', language: '编程语言', license: '许可证'
}

export const matchModeLabel = {
  exact: '精确匹配', contains: '包含匹配', prefix: '前缀匹配', suffix: '后缀匹配', regex: '正则匹配'
}

export const engineInfo = {
  trivy: { name: 'Trivy', type: 'Go 二进制', desc: '依赖漏洞扫描，支持多语言生态 CVE 匹配', color: '#2563eb' },
  semgrep: { name: 'Semgrep', type: 'Python CLI', desc: 'SAST 代码静态分析，内置安全/质量规则集', color: '#7c3aed' },
  depreach: { name: 'DepReach', type: 'Python 模块', desc: 'SCA + 可达性分析，判断漏洞函数是否被实际调用', color: '#0891b2' },
  osvscanner: { name: 'OSV-Scanner', type: 'Go 二进制', desc: 'OSV 开源漏洞数据库扫描 + 调用分析', color: '#059669' },
  jelly: { name: 'Jelly', type: 'Node.js 二进制', desc: 'JS/TS 调用图构建 + 漏洞模式匹配定位', color: '#d97706' }
}

export const reportTemplateLabel = {
  default: '通用模板', evaluation: '评估专用（含可达性/合规/SBOM）'
}

export const llmEndpointLabel = {
  deepseek: 'DeepSeek API', openai: 'OpenAI API'
}

export function formatScore(score) {
  if (score == null) return '--'
  return Math.round(score)
}

export function getLevelFromScore(score) {
  if (score == null) return 'none'
  if (score >= 90) return 'safe'
  if (score >= 75) return 'low'
  if (score >= 60) return 'medium'
  if (score >= 40) return 'high'
  return 'critical'
}
