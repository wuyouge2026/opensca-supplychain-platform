const API_BASE = '/api'

async function request(url, options = {}) {
  try {
    const res = await fetch(`${API_BASE}${url}`, {
      headers: { 'Content-Type': 'application/json' },
      ...options,
    })
    if (!res.ok) {
      const errData = await res.json().catch(() => ({}))
      throw new Error(errData.detail || `请求失败: ${res.status}`)
    }
    return await res.json()
  } catch (err) {
    if (err.message.includes('fetch')) {
      console.warn('后端服务未启动，使用 Mock 数据')
      return null
    }
    throw err
  }
}

/** GET /health — 健康检查 */
export async function healthCheck() {
  return request('/health')
}

/** POST /scan — 提交扫描任务 */
export async function submitScan(config) {
  return request('/scan', {
    method: 'POST',
    body: JSON.stringify(config),
  })
}

/** GET /scan/:scanId — 查询单个扫描结果 */
export async function getScanResult(scanId) {
  return request(`/scan/${scanId}`)
}

/** GET /scan — 列出所有扫描任务 */
export async function listScans() {
  return request('/scan')
}

/** 获取扫描是否可用 / 后端状态 */
export async function checkBackendStatus() {
  const res = await healthCheck()
  if (res && res.status === 'ok') {
    return { online: true, version: res.version }
  }
  return { online: false, version: null }
}

/** 构建扫描请求体（从表单数据映射到后端 Schema） */
export function buildScanRequest(formData) {
  // Map frontend rule keys to backend fields
  const ruleMap = {
    cnVulnDb: 'enable_cn_vuln',
    malwareCheck: 'enable_malicious',
    sourceRisk: 'enable_source_risk',
    versionPolicy: 'enable_version_policy',
    licenseCheck: 'enable_license_check',
    aiMalwareCheck: 'enable_ai',
  }

  const payload = {
    project_path: formData.projectPath,
    formats: Object.keys(formData.formats).filter(f => formData.formats[f]).map(f => f.toLowerCase()),
    output_dir: formData.outputDir || './output',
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
  }

  // Add optional engine config fields
  if (formData.trivyPath) payload['trivy_path'] = formData.trivyPath
  if (formData.semgrepPath) payload['semgrep_path'] = formData.semgrepPath
  if (formData.depreachPath) payload['depreach_path'] = formData.depreachPath
  if (formData.reportTemplate) payload['report_template'] = formData.reportTemplate

  return payload
}
