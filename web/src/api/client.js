import sdkRequest from '../sdk/request'

const API_BASE = '/api'
export const TOKEN_KEY = 'token'

export function getAuthToken() {
  if (typeof window === 'undefined') return ''
  return window.localStorage.getItem(TOKEN_KEY) || ''
}

export function setAuthToken(token) {
  if (typeof window === 'undefined') return
  if (token) window.localStorage.setItem(TOKEN_KEY, token)
  else window.localStorage.removeItem(TOKEN_KEY)
}

async function request(url, options = {}) {
  const method = (options.method || 'GET').toLowerCase()
  const body = options.body !== undefined ? toRequestBody(options.body) : undefined
  try {
    const res = await sdkRequest({
      method,
      url,
      data: body,
      headers: { ...(options.headers || {}) },
      responseType: options.responseType || 'json',
    })
    if (options.responseType === 'blob') return res
    return res.data
  } catch (err) {
    throw new Error(err.response?.data?.message || err.response?.data?.detail || err.message || '请求失败')
  }
}

function toRequestBody(body) {
  if (typeof FormData !== 'undefined' && body instanceof FormData) return body
  return JSON.stringify(body)
}

function shouldUseMockData() {
  return Boolean(import.meta.env.DEV && import.meta.env.VITE_ENABLE_MOCK_DATA === 'true')
}

// ============================================================
// 健康检查
// ============================================================

/** GET /health — 健康检查 */
export async function healthCheck() {
  return request('/health')
}

/** 获取扫描是否可用 / 后端状态 */
export async function checkBackendStatus() {
  const res = await healthCheck()
  if (res && res.status === 'ok') {
    return { online: true, version: res.version }
  }
  return { online: false, version: null }
}

// ============================================================
// 扫描任务
// ============================================================

/** POST /scan — 提交扫描任务 */
export async function submitScan(config) {
  if (config instanceof FormData) {
    return request('/scans', { method: 'POST', body: config })
  }
  return request('/scans', { method: 'POST', body: JSON.stringify(config) })
}

/** GET /scan/:scanId — 查询单个扫描结果 */
export async function getScanResult(scanId) {
  return request(`/scans/${scanId}`)
}

/** GET /scans/:scanId — 查询 Spring 业务扫描任务 */
export async function fetchScanTask(scanId) {
  return request(`/scans/${encodeURIComponent(scanId)}`)
}

/** GET /scans — 列出 Spring 业务扫描任务 */
export async function fetchScanTasks() {
  return request('/scans')
}

/** GET /scan — 列出所有扫描任务 */
export async function listScans() {
  return request('/scans')
}

/** POST /scans/:id/cancel — 取消扫描任务 */
export async function cancelScan(id) {
  return request(`/scans/${encodeURIComponent(id)}/cancel`, { method: 'POST' })
}

/** 构建扫描请求体（从表单数据映射到后端 Schema） */
export function buildScanRequest(formData) {
  const payload = {
    project_path: formData.projectPath,
    formats: Object.keys(formData.formats || {}).filter(f => formData.formats[f]).map(f => f.toLowerCase()),
    output_dir: formData.outputDir || './output',
    tenant_id: formData.tenantId || '',
    workspace_id: formData.workspaceId || '',
    project_id: formData.projectId || '',
    project_name: formData.projectName || '',
    customer_name: formData.customerName || '',
    owner: formData.owner || '',
    tags: formData.tags || [],
    enable_cn_vuln: formData.rules?.cnVulnDb ?? true,
    enable_malicious: formData.rules?.malwareCheck ?? true,
    enable_source_risk: formData.rules?.sourceRisk ?? true,
    enable_version_policy: formData.rules?.versionPolicy ?? true,
    enable_license_check: formData.rules?.licenseCheck ?? true,
    enable_ai: formData.rules?.aiMalwareCheck ?? false,
    ai_model_path: formData.aiModelPath || '',
    ai_threshold: formData.aiThreshold ?? 0.8,
    custom_rules_path: formData.customRulesDir || '',
    cn_vuln_db: formData.demoPath || '',
    enable_llm: formData.enableLlm || false,
    llm_api_key: formData.llmApiKey || '',
    llm_endpoint: formData.llmEndpoint || '',
    sbom_sign_key: formData.sbomSignKey || '',
    enable_container_check: formData.enableContainerCheck || false,
    enable_lifecycle_check: formData.enableLifecycleCheck || false,
    enable_activity_check: formData.enableActivityCheck || false,
    dast_url: formData.dastUrl || '',
    dast_path: formData.dastPath || '',
    enable_iast: formData.enableIast || false,
    iast_path: formData.iastPath || '',
    iast_report_path: formData.iastReportPath || '',
    enable_fuzzing: formData.enableFuzzing || false,
    fuzzing_path: formData.fuzzingPath || '',
    fuzzing_corpus_path: formData.fuzzingCorpusPath || '',
    enable_secret_scan: formData.enableSecretScan || false,
    enable_provenance_check: formData.enableProvenanceCheck || false,
  }

  if (formData.trivyPath) payload['trivy_path'] = formData.trivyPath
  if (formData.semgrepPath) payload['semgrep_path'] = formData.semgrepPath
  if (formData.depreachPath) payload['depreach_path'] = formData.depreachPath
  if (formData.reportTemplate) payload['report_template'] = formData.reportTemplate

  return payload
}

// ============================================================
// 资产清单 (Task 1)
// ============================================================

/** GET /assets — 获取资产清单 */
export async function fetchAssets() {
  const data = await request('/assets')
  if (data) return data
  return shouldUseMockData() ? MOCK_DATA.assets : []
}

/** POST /assets — 创建或更新资产 */
export async function upsertAsset(asset) {
  return request('/assets', {
    method: 'POST',
    body: JSON.stringify(asset),
  })
}

/** DELETE /assets/:id — 删除手工维护资产 */
export async function deleteAsset(id) {
  return request(`/assets/${encodeURIComponent(id)}`, { method: 'DELETE' })
}

/** GET /assets/:id — 获取资产详情 */
export async function fetchAssetDetail(id) {
  return request(`/assets/${id}`)
}

// ============================================================
// 项目与供应商
// ============================================================

/** GET /tenants — 获取租户列表 */
export async function fetchTenants() {
  const data = await request('/tenants')
  return data || []
}

/** POST /tenants — 创建或更新租户 */
export async function upsertTenant(tenant) {
  return request('/tenants', {
    method: 'POST',
    body: JSON.stringify(tenant),
  })
}

/** GET /workspaces — 获取工作区列表 */
export async function fetchWorkspaces(filters = {}) {
  const params = new URLSearchParams()
  if (filters.tenantId) params.set('tenant_id', filters.tenantId)
  const qs = params.toString()
  const data = await request(`/workspaces${qs ? '?' + qs : ''}`)
  return data || []
}

/** POST /workspaces — 创建或更新工作区 */
export async function upsertWorkspace(workspace) {
  return request('/workspaces', {
    method: 'POST',
    body: JSON.stringify(workspace),
  })
}

/** GET /projects — 获取评估项目列表 */
export async function fetchProjects(filters = {}) {
  const params = new URLSearchParams()
  if (filters.tenantId) params.set('tenant_id', filters.tenantId)
  if (filters.workspaceId) params.set('workspace_id', filters.workspaceId)
  const qs = params.toString()
  const data = await request(`/projects${qs ? '?' + qs : ''}`)
  return data || []
}

/** POST /projects — 创建或更新评估项目 */
export async function upsertProject(project) {
  return request('/projects', {
    method: 'POST',
    body: JSON.stringify(project),
  })
}

/** DELETE /projects/:id — 删除项目档案 */
export async function deleteProject(id) {
  return request(`/projects/${encodeURIComponent(id)}`, { method: 'DELETE' })
}

/** GET /projects/:id/members — 获取项目成员 */
export async function fetchProjectMembers(id) {
  return request(`/projects/${encodeURIComponent(id)}/members`)
}

/** POST /projects/:id/members — 更新项目成员授权 */
export async function upsertProjectMember(id, member) {
  return request(`/projects/${encodeURIComponent(id)}/members`, {
    method: 'POST',
    body: JSON.stringify(member),
  })
}

/** GET /projects/:id/evidence/export — 证据包下载地址 */
export function getProjectEvidenceExportUrl(id) {
  const params = new URLSearchParams()
  const token = getAuthToken()
  if (token) params.set("access_token", token)
  const qs = params.toString()
  return `${API_BASE}/projects/${encodeURIComponent(id)}/evidence/export${qs ? '?' + qs : ''}`
}

/** GET /suppliers — 获取供应商列表 */
export async function fetchSuppliers() {
  const data = await request('/suppliers')
  return data || []
}

/** POST /suppliers — 创建或更新供应商 */
export async function upsertSupplier(supplier) {
  return request('/suppliers', {
    method: 'POST',
    body: JSON.stringify(supplier),
  })
}

/** DELETE /suppliers/:id — 删除供应商 */
export async function deleteSupplier(id) {
  return request(`/suppliers/${encodeURIComponent(id)}`, { method: 'DELETE' })
}

// ============================================================
// SBOM 中心 (Task 1)
// ============================================================

/** GET /sbom — 获取 SBOM 项目列表 */
export async function fetchSbomProjects() {
  const data = await request('/sbom')
  if (data) return data
  return shouldUseMockData() ? MOCK_DATA.sboms : []
}

/** GET /sbom/:project — 获取项目 SBOM 详情 */
export async function fetchSbomDetail(project) {
  return request(`/sbom/${encodeURIComponent(project)}`)
}

/** POST /sbom — 上传 SBOM JSON */
export async function uploadSbom(sbomRecord) {
  return request('/sbom', {
    method: 'POST',
    body: JSON.stringify(sbomRecord),
  })
}

/** GET /sbom/compare — 对比两个 SBOM */
export async function compareSbom(base, target) {
  const params = new URLSearchParams({ base, target })
  return request(`/sbom/compare?${params.toString()}`)
}

// ============================================================
// 风险发现 (Task 2)
// ============================================================

/** GET /findings — 获取风险发现列表 */
export async function fetchFindings(filters = {}) {
  const params = new URLSearchParams()
  if (filters.severity) params.set('severity', filters.severity)
  if (filters.status) params.set('status', filters.status)
  if (filters.project) params.set('project', filters.project)
  if (filters.component) params.set('component', filters.component)
  if (filters.search) params.set('search', filters.search)
  const qs = params.toString()
  const url = `/findings${qs ? '?' + qs : ''}`
  const data = await request(url)
  if (data) return data
  return shouldUseMockData() ? MOCK_DATA.findings : []
}

/** GET /findings/:id — 获取发现详情 */
export async function fetchFindingDetail(id) {
  return request(`/findings/${id}`)
}

/** PUT /findings/:id/status — 更新风险状态 */
export async function updateFindingStatus(id, status, comment = '') {
  return request(`/findings/${encodeURIComponent(id)}/review`, {
    method: 'POST',
    body: JSON.stringify({ status, reviewer: '', comment }),
  })
}

/** PUT /findings/status — 批量更新风险状态 */
export async function bulkUpdateFindingStatus(findingIds, status, comment = '') {
  // SpringBoot 暂不支持批量更新, 逐条提交 review
  for (const id of findingIds) {
    await updateFindingStatus(id, status, comment);
  }
}

/** POST /findings/:id/review — 添加人工复核记录 */
export async function addFindingReview(id, review) {
  return request(`/findings/${encodeURIComponent(id)}/review`, {
    method: 'POST',
    body: JSON.stringify(review),
  })
}

/** POST /findings/:id/retest — 添加复测记录 */
export async function addFindingRetest(id, retest) {
  return request(`/findings/${encodeURIComponent(id)}/retest`, {
    method: 'POST',
    body: JSON.stringify(retest),
  })
}

// ============================================================
// 策略配置 (Task 2)
// ============================================================

/** GET /policy — 获取当前策略 */
export async function fetchPolicy() {
  const data = await request('/policy')
  if (data) return data
  return shouldUseMockData() ? {
    weights: { vulnerability_density: 30, exploit_difficulty: 20, license_risk: 10, source_risk: 15, version_policy: 10, malicious_risk: 15 },
    thresholds: { block_score: 40, warn_score: 60, critical_vulns_block: 1, high_vulns_warn: 3 },
    gates: { block_malicious: true, block_critical_license: true, block_cvss_9plus: true },
    policies: MOCK_DATA.policies,
  } : { weights: {}, thresholds: {}, gates: {}, policies: [] }
}

/** PUT /policy/weights — 更新评分权重 */
export async function updatePolicyWeights(weights) {
  return request('/policy/weights', {
    method: 'PUT',
    body: JSON.stringify(weights),
  })
}

/** PUT /policy/thresholds — 更新阈值 */
export async function updatePolicyThresholds(thresholds) {
  return request('/policy/thresholds', {
    method: 'PUT',
    body: JSON.stringify(thresholds),
  })
}

/** PUT /policy/gates — 更新闸门 */
export async function updatePolicyGates(gates) {
  return request('/policy/gates', {
    method: 'PUT',
    body: JSON.stringify(gates),
  })
}

// ============================================================
// 报告中心 (Task 2)
// ============================================================

/** GET /reports — 获取报告列表 */
export async function fetchReports(filters = {}) {
  const params = new URLSearchParams()
  if (filters.scanTaskId) params.set('scanTaskId', filters.scanTaskId)
  const data = await request(`/reports${params.toString() ? '?' + params.toString() : ''}`)
  if (data) return data
  return shouldUseMockData() ? MOCK_DATA.reports : []
}

/** GET /reports/:id — 获取报告元数据 */
export async function fetchReport(reportId) {
  return request(`/reports/${encodeURIComponent(reportId)}`)
}

/** GET /reports/:id/download — 下载报告 */
export function getReportDownloadUrl(reportId) {
  const params = new URLSearchParams()
  const token = getAuthToken()
  if (token) params.set("access_token", token)
  const qs = params.toString()
  return `${API_BASE}/reports/${encodeURIComponent(reportId)}/download${qs ? '?' + qs : ''}`
}

// ============================================================
// 等保合规 (Task 4)
// ============================================================

/** GET /compliance/controls — 获取等保控制项 */
export async function fetchComplianceControls() {
  return request('/compliance/controls')
}

/** GET /compliance/check/:scanId — 执行等保合规检查 */
export async function checkCompliance(scanId) {
  return request(`/compliance/check/${encodeURIComponent(scanId)}`)
}

// ============================================================
// 认证
// ============================================================

/** POST /auth/login — 用户登录 */
export async function login(username, password) {
  const data = await request('/auth/login', {
    method: 'POST',
    body: JSON.stringify({ username, password }),
  })
  if (data?.token) setAuthToken(data.token)
  return data
}

/** GET /auth/me — 获取当前用户信息 */
export async function fetchCurrentUser() {
  return request('/auth/me')
}

/** 清除本地登录态 */
export function logout() {
  setAuthToken('')
}

/** 获取当前本地 Token */
export function getStoredToken() {
  return getAuthToken()
}

/** API helper — 兼容 import api 与 import { api } 两种用法 */
export const api = {
  get: (url, options = {}) => request(url, { ...options, method: 'GET' }),
  post: (url, body, options = {}) => request(url, { ...options, method: 'POST', body: toRequestBody(body) }),
  put: (url, body, options = {}) => request(url, { ...options, method: 'PUT', body: toRequestBody(body) }),
  delete: (url, options = {}) => request(url, { ...options, method: 'DELETE' }),
}

export default api

// ============================================================
// Mock Data — 供前端页面在后端不可用时回退使用
// ============================================================

export const MOCK_DATA = {
  // 仪表板 KPI
  kpiData: [
    { label: '项目总数', value: '12', change: '+2', changeUp: true },
    { label: '今日扫描', value: '8', change: '+3', changeUp: true },
    { label: '极危风险', value: '3', change: '-1', changeUp: false },
    { label: '平均评分', value: '66.3', change: '+5.2', changeUp: true },
    { label: '平均风险分', value: '28.5', change: '-3.1', changeUp: false },
    { label: '合规率', value: '92%', change: '+2%', changeUp: true },
  ],

  // 资产清单
  assets: [
    { id: 1, name: 'lodash', version: '4.17.21', ecosystem: 'npm', projects: 3, vulns: 5, critical: 2, score: 92, license: 'MIT' },
    { id: 2, name: 'axios', version: '0.27.2', ecosystem: 'npm', projects: 2, vulns: 4, critical: 1, score: 85, license: 'MIT' },
    { id: 3, name: 'jackson-databind', version: '2.13.4', ecosystem: 'Java', projects: 4, vulns: 6, critical: 3, score: 78, license: 'Apache 2.0' },
    { id: 4, name: 'spring-core', version: '5.3.24', ecosystem: 'Java', projects: 3, vulns: 3, critical: 1, score: 72, license: 'Apache 2.0' },
    { id: 5, name: 'requests', version: '2.28.1', ecosystem: 'Python', projects: 2, vulns: 2, critical: 0, score: 65, license: 'Apache 2.0' },
    { id: 6, name: 'golang.org/x/net', version: '0.5.0', ecosystem: 'Go', projects: 2, vulns: 3, critical: 1, score: 70, license: 'BSD' },
    { id: 7, name: 'express', version: '4.18.2', ecosystem: 'npm', projects: 3, vulns: 2, critical: 0, score: 88, license: 'MIT' },
    { id: 8, name: 'boto3', version: '1.26.0', ecosystem: 'Python', projects: 1, vulns: 1, critical: 0, score: 55, license: 'Apache 2.0' },
    { id: 9, name: 'react', version: '18.2.0', ecosystem: 'npm', projects: 2, vulns: 0, critical: 0, score: 15, license: 'MIT' },
    { id: 10, name: 'log4j-core', version: '2.20.0', ecosystem: 'Java', projects: 3, vulns: 8, critical: 4, score: 95, license: 'Apache 2.0' },
    { id: 11, name: 'serde', version: '1.0.160', ecosystem: 'Rust', projects: 1, vulns: 1, critical: 0, score: 30, license: 'MIT' },
    { id: 12, name: 'gunicorn', version: '20.1.0', ecosystem: 'Python', projects: 1, vulns: 2, critical: 0, score: 42, license: 'MIT' },
    { id: 13, name: 'openssl', version: '1.1.1t', ecosystem: '其他', projects: 4, vulns: 4, critical: 2, score: 80, license: 'OpenSSL' },
    { id: 14, name: 'gin-gonic/gin', version: '1.9.0', ecosystem: 'Go', projects: 2, vulns: 1, critical: 0, score: 28, license: 'MIT' },
    { id: 15, name: 'tokio', version: '1.28.0', ecosystem: 'Rust', projects: 1, vulns: 0, critical: 0, score: 10, license: 'MIT' },
  ],

  // SBOM 列表
  sboms: [
    { project: 'spring-boot-app', version: 'v1.2.0', generated: '2026-06-13 14:30', components: 156, level: 'medium' },
    { project: 'react-frontend', version: 'v2.0.1', generated: '2026-06-13 13:20', components: 89, level: 'low' },
    { project: 'node-api-service', version: 'v3.1.0', generated: '2026-06-13 11:45', components: 234, level: 'critical' },
    { project: 'python-ml-pipeline', version: 'v1.0.0', generated: '2026-06-12 16:10', components: 67, level: 'medium' },
    { project: 'go-micro-service', version: 'v0.9.5', generated: '2026-06-12 10:00', components: 45, level: 'safe' },
  ],

  // 风险发现
  findings: Array.from({ length: 20 }, (_, i) => {
    const severities = ['极危', '高危', '中危', '低危']
    const statuses = ['待处理', '处理中', '已修复', '已忽略']
    const types = ['CVE', '恶意包', '许可证违规', '已弃用']
    const projects = ['spring-boot-app', 'react-frontend', 'node-api-service', 'python-ml-pipeline', 'go-micro-service']
    const sev = severities[i % 4]
    const cvssMap = { '极危': 9.8, '高危': 7.5, '中危': 5.2, '低危': 3.1 }
    const titles = [
      'Apache Log4j 远程代码执行漏洞', 'Spring Framework 表达式注入',
      'lodash 原型污染漏洞', 'axios SSRF 漏洞',
      'Python urllib3 请求伪造', 'Jackson 反序列化漏洞',
      'OpenSSL 缓冲区溢出', 'Express 中间件绕过',
      'Golang net/http 请求走私', 'React 跨站脚本漏洞',
    ]
    const components = ['lodash', 'axios', 'jackson-databind', 'spring-core', 'openssl', 'log4j-core', 'requests', 'express', 'golang.org/x/net', 'serde']
    return {
      id: i + 1,
      cveId: `CVE-2024-${String(1000 + i).padStart(4, '0')}`,
      title: titles[i % 10],
      severity: sev,
      cvss: cvssMap[sev],
      component: components[i % 10],
      project: projects[i % 5],
      status: statuses[i % 4],
      type: types[i % 4],
      affectedVersion: ['<=4.17.20', '<=0.27.2', '<=2.13.4', '<=5.3.24', '<=1.1.1t', '<=2.20.0', '<=2.28.1', '<=4.18.2', '<=0.5.0', '<=1.0.160'][i % 10],
      fixedVersion: ['4.17.21', '0.28.0', '2.15.0', '5.3.25', '1.1.1u', '2.21.0', '2.28.2', '4.18.3', '0.6.0', '1.0.161'][i % 10],
    }
  }),

  // 报告列表
  reports: [
    { name: 'spring-boot-app 安全报告', generated: '2026-06-13 14:30', format: 'HTML', status: '已完成', score: 72, level: 'medium', components: 156, findings: 23 },
    { name: 'react-frontend SBOM 报告', generated: '2026-06-13 13:20', format: 'JSON', status: '已完成', score: 85, level: 'low', components: 89, findings: 12 },
    { name: 'node-api-service 安全报告', generated: '2026-06-13 11:45', format: 'PDF', status: '已完成', score: 45, level: 'critical', components: 234, findings: 67 },
    { name: '全项目汇总报告', generated: '2026-06-12 16:10', format: 'HTML', status: '已完成', score: 62, level: 'medium', components: 500, findings: 120 },
    { name: 'python-ml-pipeline 审计报告', generated: '2026-06-12 10:00', format: 'PDF', status: '已完成', score: 65, level: 'medium', components: 67, findings: 15 },
  ],

  // 策略列表
  policies: [
    { name: '默认安全策略', riskThreshold: 60, blockMalicious: true, blockLicense: false, blockHighVulns: 3, status: '启用' },
    { name: '严格策略', riskThreshold: 40, blockMalicious: true, blockLicense: true, blockHighVulns: 1, status: '启用' },
    { name: '宽松策略', riskThreshold: 80, blockMalicious: false, blockLicense: false, blockHighVulns: 5, status: '禁用' },
  ],

  // 等保合规控制项
  complianceControls: [
    { id: "8.1.1", name: "身份鉴别", status: "符合", severity: "高危" },
    { id: "8.1.2", name: "访问控制", status: "部分符合", severity: "高危" },
    { id: "8.1.3", name: "安全审计", status: "符合", severity: "中危" },
    { id: "8.1.4", name: "入侵防范", status: "不符合", severity: "严重" },
    { id: "8.1.5", name: "数据完整性", status: "未覆盖", severity: "高危" },
    { id: "8.1.6", name: "剩余信息保护", status: "未覆盖", severity: "低危" },
  ],
}
