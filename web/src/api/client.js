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

// ============================================================
// 客户上下文（2026-11 多客户隔离）："数据随客户走"
// - 值存 localStorage 跨会话保持；切换时派发全局事件，已挂载页面监听后重新拉取
// - 各 fetch* 函数由页面显式传入 customerId，不在此层隐式注入（避免污染无关接口）
// ============================================================
export const ACTIVE_CUSTOMER_KEY = 'activeCustomerId'
export const ACTIVE_CUSTOMER_EVENT = 'activecustomerchanged'

/** 当前激活客户 id（字符串，空串 = 全部客户视角） */
export function getActiveCustomerId() {
  if (typeof window === 'undefined') return ''
  return window.localStorage.getItem(ACTIVE_CUSTOMER_KEY) || ''
}

/** 设置激活客户；空值清除回"全部客户"视角并广播事件 */
export function setActiveCustomerId(id) {
  if (typeof window === 'undefined') return
  const normalized = id ? String(id) : ''
  if (normalized) window.localStorage.setItem(ACTIVE_CUSTOMER_KEY, normalized)
  else window.localStorage.removeItem(ACTIVE_CUSTOMER_KEY)
  window.dispatchEvent(new CustomEvent(ACTIVE_CUSTOMER_EVENT, { detail: normalized }))
}

/**
 * 向服务端确认当前令牌是否仍然有效。
 *
 * 仅判断 localStorage 里"有没有 token"无法构成鉴权（任意字符串都能通过），
 * 因此受保护路由必须以此结果为准（审计 P2-6）。
 *
 * @returns {Promise<object|null>} 会话有效时返回用户信息，否则 null。
 */
export async function verifySession() {
  const token = getAuthToken()
  if (!token) return null
  try {
    const res = await fetch(`${API_BASE}/auth/me`, {
      headers: { Authorization: `Bearer ${token}` },
    })
    if (!res.ok) return null
    return await res.json()
  } catch {
    return null
  }
}

/** 清除本地令牌（服务端判定会话失效时调用）。 */
export function clearAuthToken() {
  setAuthToken('')
  if (typeof window !== 'undefined') {
    window.localStorage.removeItem('user')
  }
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
    // withMeta：需要响应头（如列表分页的 X-Total-Count）时调用方显式索取
    if (options.withMeta) {
      return { data: res.data, total: readTotalCount(res.headers), headers: res.headers }
    }
    return res.data
  } catch (err) {
    // 保留 HTTP 状态：页面需要据此区分“无权限(403)”“未登录(401)”与普通错误
    const error = new Error(err.response?.data?.message || err.response?.data?.detail || err.message || '请求失败')
    error.status = err.response?.status
    error.response = err.response
    throw error
  }
}

function toRequestBody(body) {
  if (typeof FormData !== 'undefined' && body instanceof FormData) return body
  // 原样传递给 axios，由 axios 的 transformRequest 自动序列化
  return body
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
  return request('/scans', { method: 'POST', body: config })
}

/**
 * A-04：大文件直传通道。
 *
 * POST /scans/upload-url 取预签名 URL → PUT 直传 MinIO → POST /scans/object
 * 登记。600MB 级安装包不经过 nginx/Spring 的 multipart 链（三层限制耦合整体绕开）。
 */
export async function presignUploadUrl(fileName) {
  return request(`/scans/upload-url?fileName=${encodeURIComponent(fileName)}`, { method: 'POST' })
}

export async function uploadFileDirect(file, onProgress) {
  const { uploadUrl, objectKey } = await presignUploadUrl(file.name)
  // 直传走同源 /s3 反代：预签名 URL 由 Spring 用内网 endpoint（minio:9000）签发，
  // 签名绑定 Host，不能改主机重签；nginx 的 /s3/ 反代会把 Host 头改回 minio:9000，
  // MinIO 验签通过。这里把预签名 URL 的主机部分替换为同源相对路径，浏览器可达。
  const browserUrl = uploadUrl.replace(/^https?:\/\/[^/]+/i, '/s3')
  // XMLHttpRequest 而非 fetch：fetch 的 body 流没有上传进度事件，大文件（600MB+）
  // 需要进度条反馈——xhr.upload.onprogress 是唯一手段。
  const resp = await new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest()
    xhr.open('PUT', browserUrl)
    xhr.setRequestHeader('Content-Type', file.type || 'application/octet-stream')
    xhr.upload.onprogress = (event) => {
      if (onProgress && event.lengthComputable) {
        onProgress(Math.round((event.loaded / event.total) * 100), event.loaded, event.total)
      }
    }
    xhr.onload = () => resolve({ ok: xhr.status >= 200 && xhr.status < 300, status: xhr.status })
    xhr.onerror = () => reject(new Error('网络错误，直传中断'))
    xhr.ontimeout = () => reject(new Error('直传超时'))
    xhr.send(file)
  })
  if (!resp.ok) {
    throw new Error(`直传对象存储失败（HTTP ${resp.status}）`)
  }
  if (onProgress) onProgress(100)
  return objectKey
}

/**
 * POST /scans（JSON 体）— 以已上传对象创建扫描（直传通道的登记步骤）。
 *
 * 字段名映射（2026-12-17 断链修复）：JSON 体走 Spring 的 CreateObjectScanRequest，
 * 该 record 族用 camelCase —— 自定义规则目录的字段是 **customRulesPath**；
 * scanner 侧字段（custom_rules_path，snake_case）由 Spring 在派发时转换，前端不直接发。
 */
export async function createObjectScan(payload) {
  return request('/scans', { method: 'POST', body: payload })
}

/**
 * GET /scans/recent-uploads — 「选择已上传制品」（方案 A）的最近上传列表。
 *
 * 数据源是 scan_task 表（按 input_object_key 去重、保留最新一次扫描），
 * 同一对象上传过一次即可反复免上传发起扫描。projectId 可选（按项目收窄），
 * q 可选（文件名包含过滤）。返回 { items: [{ objectKey, fileName, projectId,
 * projectName, lastScanTaskId, lastScanStatus, uploadedAt }] }。
 */
export async function fetchRecentUploads({ projectId, q } = {}) {
  const params = new URLSearchParams()
  if (projectId) params.set('projectId', String(projectId))
  if (q) params.set('q', String(q))
  const qs = params.toString()
  const body = await request(`/scans/recent-uploads${qs ? '?' + qs : ''}`)
  return (body && body.items) || []
}

/** GET /scan/:scanId — 查询单个扫描结果 */
export async function getScanResult(scanId) {
  return request(`/scans/${scanId}`)
}

/** GET /scans/:scanId — 查询 Spring 业务扫描任务 */
export async function fetchScanTask(scanId) {
  return request(`/scans/${encodeURIComponent(scanId)}`)
}

/**
 * GET /scans — 列出 Spring 业务扫描任务。
 *
 * 支持可选分页：传 { limit, offset } 时后端按页切片（返回仍是数组），
 * 调用方用"返回条数是否等于 limit"判断有没有下一页。不传则保持整表行为。
 */
export async function fetchScanTasks({ limit, offset } = {}) {
  const params = new URLSearchParams()
  if (limit) params.set('limit', String(limit))
  if (offset) params.set('offset', String(offset))
  const qs = params.toString()
  return request(`/scans${qs ? '?' + qs : ''}`)
}

/** GET /scan — 列出所有扫描任务 */
export async function listScans() {
  return request('/scans')
}

/** POST /scans/:id/cancel — 取消扫描任务 */
export async function cancelScan(id) {
  return request(`/scans/${encodeURIComponent(id)}/cancel`, { method: 'POST' })
}

/**
 * 事后归档（R4，仅 ADMIN）：把无项目的已完成任务挂到指定项目并补跑资产同步。
 * 返回 { taskId, projectId, projectName, findingsMoved, assetsSynced }；
 * 已关联项目的任务会收到 409。
 */
export async function attachScanProject(id, projectId) {
  return request(`/scans/${encodeURIComponent(id)}/attach-project?projectId=${encodeURIComponent(projectId)}`, { method: 'POST' })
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
    enable_misconfig_check: formData.enableMisconfigCheck || false,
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
    enable_cicd_check: formData.enableCicdCheck || false,
    // 扫描引擎勾选（per-engine selection）：键名与 scanner 请求模型一致（snake_case）。
    // 缺省/undefined 时 JSON 序列化会丢掉该字段 = 「全部引擎跑」，与老调用方行为一致；
    // 空数组是后端 400，前端在 Scan.jsx 已先拦下。
    enabled_engines: formData.enabledEngines,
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

/** GET /assets — 获取资产清单（customerId：可选客户过滤，2026-11 多客户隔离） */
export async function fetchAssets(filters = {}) {
  const qs = filters.customerId ? `?customerId=${encodeURIComponent(filters.customerId)}` : ''
  const data = await request(`/assets${qs}`)
  if (data) return data
  return shouldUseMockData() ? MOCK_DATA.assets : []
}

/** POST /assets — 创建手工维护资产（服务端 INSERT；更新必须走 PUT /assets/:id） */
export async function upsertAsset(asset) {
  return request('/assets', {
    method: 'POST',
    body: asset,
  })
}

/**
 * PUT /assets/:id — 按 id 更新资产（手工建档的编辑路径）。
 *
 * 为什么不能复用 POST：后端 `POST /assets` 是 create（忽略 id，直接 INSERT），用它对已有
 * 资产“保存”会多出一条重复记录。载荷与 POST 相同（UpsertAssetRequest）。
 */
export async function updateAsset(id, asset) {
  return request(`/assets/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: asset,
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

/** GET /projects — 获取评估项目列表 */
export async function fetchProjects(filters = {}) {
  const params = new URLSearchParams()
  if (filters.tenantId) params.set('tenant_id', filters.tenantId)
  if (filters.workspaceId) params.set('workspace_id', filters.workspaceId)
  // 多客户隔离：customerId 由页面从客户上下文 hook 传入（可选）
  if (filters.customerId) params.set('customerId', filters.customerId)
  const qs = params.toString()
  const data = await request(`/projects${qs ? '?' + qs : ''}`)
  return data || []
}

/** POST /projects — 创建或更新评估项目 */
export async function upsertProject(project) {
  return request('/projects', {
    method: 'POST',
    body: project,
  })
}

/** DELETE /projects/:id — 删除项目档案 */
export async function deleteProject(id) {
  return request(`/projects/${encodeURIComponent(id)}`, { method: 'DELETE' })
}

/**
 * GET /projects/:id/supply-chain-graph — 项目级供应链拓扑（依赖图 + 风险评分 + 关键路径）。
 *
 * 数据来自平台库里的节点/边（扫描回调时落库）；返回的 `notice` 非空表示图数据不完整，
 * 页面必须原样展示，不能只画孤立节点。
 */
export async function fetchSupplyChainGraph(projectId, scanTaskId) {
  const query = scanTaskId ? `?scanTaskId=${encodeURIComponent(scanTaskId)}` : ''
  return request(`/projects/${encodeURIComponent(projectId)}/supply-chain-graph${query}`)
}

/**
 * GET /projects/:id/supply-chain-graph/appendix — 供应链拓扑附录（HTML）下载地址。
 *
 * 与 VEX 附录同一取舍：主报告由扫描服务在扫描时生成，拓扑是扫描后按需计算的产物，
 * 两者时间上不可能一致，因此单独出一份附录，口径与主报告并列。
 * 接口仅管理员可调（对外交付物），令牌走 Authorization 头。
 */
export function getTopologyAppendixUrl(projectId, scanTaskId) {
  const params = new URLSearchParams()
  if (scanTaskId) params.set('scanTaskId', scanTaskId)
  const qs = params.toString()
  return `${API_BASE}/projects/${encodeURIComponent(projectId)}/supply-chain-graph/appendix${qs ? '?' + qs : ''}`
}

/** GET /projects/:id/members — 获取项目成员 */
export async function fetchProjectMembers(id) {
  return request(`/projects/${encodeURIComponent(id)}/members`)
}

/** POST /projects/:id/members — 更新项目成员授权 */
export async function upsertProjectMember(id, member) {
  return request(`/projects/${encodeURIComponent(id)}/members`, {
    method: 'POST',
    body: member,
  })
}

/**
 * 带鉴权的文件下载：用 Authorization 头请求后以 blob 落盘。
 * 不再把令牌拼进 URL（避免进入浏览器历史、Referer 与网关 access log）。
 */
export async function downloadWithAuth(url, filename) {
  const token = getAuthToken()
  const res = await fetch(url, { headers: token ? { Authorization: `Bearer ${token}` } : {} })
  if (!res.ok) throw new Error(`下载失败: HTTP ${res.status}`)
  const blob = await res.blob()
  const objectUrl = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = objectUrl
  if (filename) link.download = filename
  document.body.appendChild(link)
  link.click()
  link.remove()
  URL.revokeObjectURL(objectUrl)
}

/** GET /projects/:id/evidence/export — 证据包下载地址（令牌走 Authorization 头） */
export function getProjectEvidenceExportUrl(id) {
  return `${API_BASE}/projects/${encodeURIComponent(id)}/evidence/export`
}

/** GET /suppliers — 获取供应商列表 */
export async function fetchSuppliers(filters = {}) {
  const qs = filters.customerId ? `?customerId=${encodeURIComponent(filters.customerId)}` : ''
  const data = await request(`/suppliers${qs}`)
  return data || []
}

/** POST /suppliers — 创建或更新供应商 */
export async function upsertSupplier(supplier) {
  return request('/suppliers', {
    method: 'POST',
    body: supplier,
  })
}

/** DELETE /suppliers/:id — 删除供应商 */
export async function deleteSupplier(id) {
  return request(`/suppliers/${encodeURIComponent(id)}`, { method: 'DELETE' })
}

/** GET /suppliers/:id — 供应商详情（SupplierDto） */
export async function fetchSupplierDetail(id) {
  return request('/suppliers/' + encodeURIComponent(id))
}

// ============================================================
// SBOM 中心 (Task 1)
// ============================================================

/** GET /sbom — 获取 SBOM 项目列表（customerId：可选客户过滤） */
export async function fetchSbomProjects(filters = {}) {
  const qs = filters.customerId ? `?customerId=${encodeURIComponent(filters.customerId)}` : ''
  const data = await request(`/sbom${qs}`)
  if (data) return data
  return shouldUseMockData() ? MOCK_DATA.sboms : []
}

/** GET /sbom/:project — 获取项目 SBOM 详情 */
export async function fetchSbomDetail(project) {
  return request(`/sbom/${encodeURIComponent(project)}`)
}

/** GET /sbom?scanTaskId=:id — 按扫描任务查该任务登记过的 SBOM（服务端按租户过滤） */
export async function fetchSbomByScanTask(scanTaskId) {
  const data = await request(`/sbom?scanTaskId=${encodeURIComponent(scanTaskId)}`)
  return data || []
}

/** POST /sbom — 上传 SBOM JSON */export async function uploadSbom(sbomRecord) {
  return request('/sbom', {
    method: 'POST',
    body: sbomRecord,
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
/**
 * POST /checklist/templates/import/preview — 解析检查表 docx（**不落库**）。
 *
 * @param file 检查表 docx（File）
 * @returns 解析结果：{itemCount, sections, items, substitutions, warnings,
 *          autoRulesStatus, autoBound, unboundRules, bindingProblems, objectKey, checksum}
 */
export async function previewChecklistTemplate(file) {
  const form = new FormData()
  // 字段名必须是 file：后端是 @RequestPart("file")
  form.append('file', file)
  return request('/checklist/templates/import/preview', { method: 'POST', body: form })
}

/**
 * POST /checklist/templates/import/commit — 模板入库（载荷来自 preview 的返回）。
 *
 * 幂等：同 templateCode + checksum 重复提交会返回既有版本（idempotent=true）。
 *
 * @param payload {templateCode, templateName, domainLabel, objectKey, checksum,
 *                 versionNote, sections, items}
 */
export async function commitChecklistTemplate(payload) {
  return request('/checklist/templates/import/commit', { method: 'POST', body: payload })
}

/**
 * POST /checklist/templates/versions/{id}/release — 发布模板版本（ADMIN）。
 *
 * 发布是通过检查表建作业的前置条件（只有 RELEASED 版本能建作业）。
 *
 * @param versionId 版本 ID
 */
export async function releaseChecklistVersion(versionId) {
  return request(`/checklist/templates/versions/${versionId}/release`, { method: 'POST' })
}

/**
 * GET /checklist/assessments — 评估作业列表（含进度与冲突数）。
 *
 * @param projectId 可选项目过滤
 */
export async function fetchChecklistAssessments(projectId) {
  const params = new URLSearchParams()
  if (projectId) params.set('projectId', projectId)
  const qs = params.toString()
  return request(`/checklist/assessments${qs ? '?' + qs : ''}`)
}

/**
 * POST /checklist/assessments — 建评估作业（版本必须是已发布的）。
 *
 * @param payload {projectId, templateVersionId, name, assessorOrg}
 */
export async function createChecklistAssessment(payload) {
  return request('/checklist/assessments', { method: 'POST', body: payload })
}

/** GET /checklist/assessments/{id} — 作业详情（含绑定的扫描任务） */
export async function fetchChecklistAssessment(id) {
  return request(`/checklist/assessments/${id}`)
}

/** POST /checklist/assessments/{id}/scans — 绑定扫描任务（技术事实基准） */
export async function bindChecklistScan(id, scanTaskId, isPrimary = true) {
  return request(`/checklist/assessments/${id}/scans`, {
    method: 'POST',
    body: { scanTaskId, isPrimary },
  })
}

/** GET /checklist/assessments/{id}/responses — 逐条应答（含条款与判定） */
export async function fetchChecklistResponses(id) {
  return request(`/checklist/assessments/${id}/responses`)
}

/** PUT /checklist/assessments/{id}/responses/{itemNo} — 保存单条人工判定 */
export async function saveChecklistResponse(id, itemNo, payload) {
  return request(`/checklist/assessments/${id}/responses/${itemNo}`, { method: 'PUT', body: payload })
}

/** POST /checklist/assessments/{id}/responses:batch — 批量保存（部分成功） */
export async function saveChecklistResponsesBatch(id, items) {
  return request(`/checklist/assessments/${id}/responses:batch`, { method: 'POST', body: { items } })
}

/** POST /checklist/assessments/{id}/autofill — 自动回填（只写机器判定与生效值） */
export async function autofillChecklistAssessment(id) {
  return request(`/checklist/assessments/${id}/autofill`, { method: 'POST' })
}

/** GET /checklist/assessments/{id}/manual-facts — 人工确认事实 */
export async function fetchChecklistManualFacts(id) {
  return request(`/checklist/assessments/${id}/manual-facts`)
}

/** PUT /checklist/assessments/{id}/manual-facts — 确认/清除人工事实（值传 null 表示清除） */
export async function putChecklistManualFacts(id, facts) {
  return request(`/checklist/assessments/${id}/manual-facts`, { method: 'PUT', body: facts })
}

/** POST /checklist/assessments/{id}/summary:recompute — 重算合成并落快照 */
export async function recomputeChecklistSummary(id) {
  return request(`/checklist/assessments/${id}/summary:recompute`, { method: 'POST' })
}

/** GET /checklist/assessments/{id}/summary — 读快照（未合成时后端返回 400） */
export async function fetchChecklistSummary(id) {
  return request(`/checklist/assessments/${id}/summary`)
}

/** GET /checklist/assessments/{id}/report-blocks — 已保存的报告章节数据（12 张无事实源的表） */
export async function fetchChecklistReportBlocks(id) {
  return request(`/checklist/assessments/${id}/report-blocks`)
}

/** PUT /checklist/assessments/{id}/report-blocks — 保存报告章节数据（整体覆盖） */
export async function saveChecklistReportBlocks(id, blocks) {
  return request(`/checklist/assessments/${id}/report-blocks`, { method: 'PUT', body: blocks })
}

/** GET /checklist/assessments/{id}/missing-materials — 材料缺口 */
export async function fetchChecklistMissingMaterials(id) {
  return request(`/checklist/assessments/${id}/missing-materials`)
}

/** POST /checklist/assessments/{id}/report — 生成报告（缺章节数据时后端 400 并列出缺哪些根键） */
export async function generateChecklistReport(id, payload = {}) {
  return request(`/checklist/assessments/${id}/report`, { method: 'POST', body: payload })
}

/** GET /checklist/assessments/{id}/report/download — 下载报告（走 blob） */
export async function downloadChecklistReport(id) {
  return request(`/checklist/assessments/${id}/report/download`, { responseType: 'blob' })
}

/**
 * DELETE /checklist/assessments/{id} — 删除评估作业（仅 DRAFT 可删）。
 *
 * 后端级联清理应答/证据/绑定扫描/人工事实/合成快照并尽力删除证据对象；
 * 已生成的报告保留在报告中心。非 DRAFT 状态返回可读 409（err.status = 409）。
 *
 * @param id 作业 ID
 */
export async function deleteChecklistAssessment(id) {
  return request(`/checklist/assessments/${id}`, { method: 'DELETE' })
}

/** GET /checklist/templates — 模板列表（含最新版本）；建作业时选版本用 */
export async function fetchChecklistTemplates() {
  return request('/checklist/templates')
}

export async function fetchFindings(filters = {}) {
  const params = new URLSearchParams()
  if (filters.severity) params.set('severity', filters.severity)
  if (filters.status) params.set('status', filters.status)
  if (filters.project) params.set('project', filters.project)
  if (filters.component) params.set('component', filters.component)
  if (filters.search) params.set('search', filters.search)
  // Q-02：过滤 info 级清单条目（扫描 #90 里 2334/2364 条 info 淹没 30 条真实风险）
  if (filters.excludeInfo) params.set('excludeInfo', 'true')
  // 按扫描任务过滤：扫描结果页要按"本次扫描"分块展示各检测组件的产出，
  // 只按项目过滤会把同项目其他次扫描的发现也拉进来（分块计数就错了）
  if (filters.scanTaskId) params.set('scanTaskId', filters.scanTaskId)
  // 多客户隔离：customerId 由页面从客户上下文 hook 传入（可选）
  if (filters.customerId) params.set('customerId', filters.customerId)
  // P0：按资产取风险（资产详情页）。asset_id 由扫描入库/回填解析；NULL 的发现是
  // 文件/配置/密钥这类非组件级风险，不属于任何资产，因此不会出现在这里。
  if (filters.assetId) params.set('assetId', filters.assetId)
  const qs = params.toString()
  const url = `/findings${qs ? '?' + qs : ''}`
  const data = await request(url)
  if (data) return data
  return shouldUseMockData() ? MOCK_DATA.findings : []
}

/**
 * 解析 X-Total-Count。兼容 Headers 实例与普通对象两种响应头形态，
 * 避免因 SDK 实现差异拿到 undefined 而回退到“当前页长度”这种错误总数。
 */
function readTotalCount(headers) {
  if (!headers) return null
  const raw = typeof headers.get === 'function' ? headers.get('x-total-count') : headers['x-total-count']
  if (raw === undefined || raw === null || raw === '') return null
  const value = Number(raw)
  return Number.isFinite(value) ? value : null
}

/**
 * GET /findings — 服务端分页版本（修复 D8：此前列表全量返回，500+ 条时首屏响应体巨大）。
 *
 * @param {object} params page 从 0 开始；size 每页条数（服务端上限 500）
 * @returns {Promise<{items: Array, total: number|null}>} total 来自 X-Total-Count，读不到时为 null
 */
export async function fetchFindingsPage(params = {}) {
  const query = new URLSearchParams()
  if (params.page !== undefined) query.set('page', String(params.page))
  if (params.size !== undefined) query.set('size', String(params.size))
  if (params.severity) query.set('severity', params.severity)
  if (params.status) query.set('status', params.status)
  if (params.scanTaskId) query.set('scanTaskId', params.scanTaskId)
  // Q-02：过滤 info 级清单条目（服务端过滤，分页与 total 同口径）
  if (params.excludeInfo) query.set('excludeInfo', 'true')
  // A-11：服务端筛选补齐（search 模糊 / source 引擎生成列 / vexStatus 真实列）
  if (params.search) query.set('search', params.search)
  // 多客户隔离（可选）
  if (params.customerId) query.set('customerId', params.customerId)
  if (params.source) query.set('source', params.source)
  if (params.vexStatus) query.set('vexStatus', params.vexStatus)
  const qs = query.toString()
  const result = await request(`/findings${qs ? '?' + qs : ''}`, { withMeta: true })
  if (result && Array.isArray(result.data)) {
    return { items: result.data, total: result.total }
  }
  return { items: shouldUseMockData() ? MOCK_DATA.findings : [], total: null }
}

export async function fetchFindingDetail(id) {
  return request(`/findings/${id}`)
}

/** PUT /findings/:id/status — 更新风险状态 */
export async function updateFindingStatus(id, status, comment = '') {
  return request(`/findings/${encodeURIComponent(id)}/review`, {
    method: 'POST',
    body: { status, reviewer: '', comment },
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
    body: review,
  })
}

/** POST /findings/:id/retest — 添加复测记录 */
export async function addFindingRetest(id, retest) {
  return request(`/findings/${encodeURIComponent(id)}/retest`, {
    method: 'POST',
    body: retest,
  })
}

// ============================================================
// VEX（漏洞可利用性声明）
// ============================================================

/**
 * PUT /findings/:id/vex — 写入 VEX 判定（仅管理员）。
 *
 * 词表与组合规则由服务端校验：NOT_AFFECTED 必须带 justification、其余状态不得带；
 * 非法取值 400、非管理员 403。每次变更都写入审计（可追溯谁批的依据什么）。
 */
export async function updateFindingVex(id, status, justification = '') {
  return request(`/findings/${encodeURIComponent(id)}/vex`, {
    method: 'PUT',
    body: { status, justification },
  })
}

/**
 * GET /findings/vex/summary — VEX 双口径统计。
 *
 * 为什么要两套数字一起用：exempted 是"依据 VEX 声明剔除"的数量，
 * effective 是"不含豁免的有效风险"。只展示降噪后的数字，等于把风险藏起来。
 */
export async function getVexSummary(filters = {}) {
  const params = new URLSearchParams()
  if (filters.projectId) params.set('projectId', filters.projectId)
  const qs = params.toString()
  return request(`/findings/vex/summary${qs ? '?' + qs : ''}`)
}

/** GET /findings/vex/export — 导出 OpenVEX 文档（仅含已做判定的条目） */
export async function exportOpenVex(filters = {}) {
  const params = new URLSearchParams()
  if (filters.projectId) params.set('projectId', filters.projectId)
  const qs = params.toString()
  return request(`/findings/vex/export${qs ? '?' + qs : ''}`)
}

/** POST /findings/vex/import — 导入 OpenVEX（仅管理员；逐条容错，返回命中/未匹配/错误统计） */
export async function importOpenVex(document) {
  return request('/findings/vex/import', { method: 'POST', body: document })
}

/**
 * GET /findings/vex/appendix — VEX 附录（HTML）下载地址。
 *
 * 附录含双口径统计与逐条声明，是随交付一起发的独立文件；
 * 令牌走 Authorization 头，因此用 downloadWithAuth 拉取，不把 token 拼进 URL。
 */
export function getVexAppendixUrl(filters = {}) {
  const params = new URLSearchParams()
  if (filters.projectId) params.set('projectId', filters.projectId)
  if (filters.scanTaskId) params.set('scanTaskId', filters.scanTaskId)
  const qs = params.toString()
  return `${API_BASE}/findings/vex/appendix${qs ? '?' + qs : ''}`
}/**
 * GET /license-policy — 当前租户的许可证策略（仅管理员）。
 */
export async function fetchLicensePolicies() {
  return request('/license-policy')
}

/**
 * PUT /license-policy/:licenseId — 新增/覆盖一条策略（仅管理员）。
 *
 * 服务端会拒绝：动作非法、DENY 不填义务（不可解释的拒绝）。前端只负责把错误原文展示出来。
 */
export async function upsertLicensePolicy(licenseId, payload) {
  return request(`/license-policy/${encodeURIComponent(licenseId)}`, {
    method: 'PUT',
    body: JSON.stringify(payload),
  })
}

/** DELETE /license-policy/:licenseId（仅管理员）。 */
export async function deleteLicensePolicy(licenseId) {
  return request(`/license-policy/${encodeURIComponent(licenseId)}`, { method: 'DELETE' })
}

/** POST /license-policy/template — 导入默认模板，只补缺失条目（仅管理员）。 */
export async function applyLicensePolicyTemplate() {
  return request('/license-policy/template', { method: 'POST' })
}

/**
 * GET /projects/:id/license-policy/evaluate — 项目许可证判定（项目成员）。
 *
 * 返回 summary（通过/需审查/拒绝/未声明）+ components（每条的 action/matchedRule/obligation/reason）
 * + notice（数据或策略缺失时的说明，页面必须原样展示，不能省略）。
 */
export async function fetchLicenseEvaluation(projectId) {
  return request(`/projects/${encodeURIComponent(projectId)}/license-policy/evaluate`)
}

/**
 * GET /projects/:id/license-policy/appendix — 许可证义务与结论附录（HTML）下载地址。
 *
 * 仅管理员可生成（对外交付物）；令牌走 Authorization 头。
 */
export function getLicenseAppendixUrl(projectId) {
  return `${API_BASE}/projects/${encodeURIComponent(projectId)}/license-policy/appendix`
}

/**
 * GET /license-policy/spdx-ids — SPDX 许可证 ID 清单（仅管理员）。
 *
 * 用于策略配置时的候选与拼写校验：写错的 ID 不会报错，只会静默落进兜底档（需审查）。
 * 返回 { available, licenseListVersion, total, licenses: [{id, name, deprecated}] }。
 * available=false 表示清单未就绪——此时不得把它读成"没有任何合法许可证"。
 */
export async function fetchSpdxLicenseIds() {
  return request('/license-policy/spdx-ids')
}

// ============================================================
// 报告中心 (Task 2)
// ============================================================

/**
 * GET /reports — 获取报告列表。
 * @param {{scanTaskId?: number|string, customerId?: number|string}} [filters]
 *   customerId 非空时后端按三条归属链（report.customer_id / 评估作业 / 扫描任务→项目）过滤
 */
export async function fetchReports(filters = {}) {
  const params = new URLSearchParams()
  if (filters.scanTaskId) params.set('scanTaskId', filters.scanTaskId)
  if (filters.customerId) params.set('customerId', filters.customerId)
  // B2：报告按项目查询——后端经 scan_task / checklist_assessment 两条归属链过滤（不加这行，
  // 页面上的「项目」下拉选了也白选：参数在客户端就被丢掉了）。
  if (filters.projectId) params.set('projectId', filters.projectId)
  const data = await request(`/reports${params.toString() ? '?' + params.toString() : ''}`)
  if (data) return data
  return shouldUseMockData() ? MOCK_DATA.reports : []
}

/** GET /reports/:id — 获取报告元数据 */
export async function fetchReport(reportId) {
  return request(`/reports/${encodeURIComponent(reportId)}`)
}

/** GET /reports/:id/download — 下载报告（令牌走 Authorization 头） */
export function getReportDownloadUrl(reportId) {
  return `${API_BASE}/reports/${encodeURIComponent(reportId)}/download`
}

// ============================================================
// 等保合规 (Task 4)
// ============================================================

/** GET /compliance/baselines — 获取可选行业基线（id / 名称 / 描述） */
export async function fetchComplianceBaselines() {
  return request('/compliance/baselines')
}

/** GET /compliance/controls?baseline= — 获取控制项；不传基线时保持历史默认行为 */
export async function fetchComplianceControls(baseline = '') {
  const qs = baseline ? `?baseline=${encodeURIComponent(baseline)}` : ''
  return request(`/compliance/controls${qs}`)
}

/** GET /compliance/check/:scanId?baseline= — 执行合规检查；基线与控制项列表保持一致 */
export async function checkCompliance(scanId, baseline = '') {
  const qs = baseline ? `?baseline=${encodeURIComponent(baseline)}` : ''
  return request(`/compliance/check/${encodeURIComponent(scanId)}${qs}`)
}

/** GET /system/ai-config — 读取 AI 大模型配置（仅管理员；密钥不回显，只返回 hasLlmApiKey） */
export async function getAiConfig() {
  return request('/system/ai-config')
}

/**
 * PUT /system/ai-config — 更新 AI 大模型配置（仅管理员）。
 *
 * 密钥语义：`llm_api_key` 缺省=保持不变；传空串=清除；传非空值=设置新密钥。
 * 密钥一旦保存不会再回显，前端不得把它写入 localStorage。
 */
/**
 * POST /system/ai-config/test — LLM 连接测试（管理员）。
 * 用表单当前值（未保存也可）向端点发最小请求；密钥缺省用已存配置。
 * 返回 {ok, latencyMs, model, sample?} 或 {ok:false, error, status?}。
 */
export async function testAiConfig(payload = {}) {
  return request('/system/ai-config/test', { method: 'POST', body: payload })
}

/**
 * POST /system/ai-config/models — 拉取 OpenAI 兼容网关的模型列表（管理员）。
 * 用表单当前值（未保存也可）向网关 /models 发 GET；密钥缺省用已存配置；
 * 可传 channelId 指定模型通道。返回 {ok, models:[...], count, normalizedEndpoint}
 * 或 {ok:false, message}（404 = 网关不支持 /models，需手动填写模型名）。
 */
export async function listAiModels(payload = {}) {
  return request('/system/ai-config/models', { method: 'POST', body: payload })
}

export async function updateAiConfig(payload) {
  return request('/system/ai-config', { method: 'PUT', body: payload })
}

/**
 * GET /system/ai-models — 列举容器内可用的 AI 模型目录（仅管理员）。
 *
 * 服务端扫描模型根（OPENSCA_AI_MODELS_ROOT，缺省 /models）下含 config.json 的子目录；
 * 根缺失时返回可读空清单（items:[]，不 500）。返回 {root, items:[{name, path, hasConfig, sizeBytes}]}。
 */
export async function listAiModelDirectories() {
  return request('/system/ai-models')
}

/**
 * GET /system/custom-rule-dirs — 列举可用的自定义规则目录（仅管理员）。
 *
 * 列表 = 注册表（system_config 键 ai.scan.custom_rule_dirs）∪ 规则根
 * （OPENSCA_CUSTOM_RULES_ROOT，缺省 /app/data/custom-rules）下含 ≥1 个规则文件的子目录；
 * source 区分 registry / auto。返回 {root, items:[{name, path, ruleFiles, source}]}。
 */
export async function listCustomRuleDirectories() {
  return request('/system/custom-rule-dirs')
}

/** POST /system/custom-rule-dirs — 手动添加规则目录（body {path}，绝对路径；重复添加幂等） */
export async function addCustomRuleDirectory(path) {
  return request('/system/custom-rule-dirs', { method: 'POST', body: { path } })
}

/** DELETE /system/custom-rule-dirs — 从注册表移除规则目录（body {path}；只影响注册表） */
export async function removeCustomRuleDirectory(path) {
  return request('/system/custom-rule-dirs', { method: 'DELETE', body: { path } })
}

// ============================================================
// 模型管理（数据集 / 训练作业 / 模型产物）——仅管理员
// ============================================================

/** GET /system/models/datasets — 已导入的训练数据集列表 */
export async function listDatasets() {
  return request('/system/models/datasets')
}

/** POST /system/models/datasets — 上传数据集（multipart，服务端校验格式与样本分布） */
export async function uploadDataset(file) {
  const formData = new FormData()
  formData.append('file', file)
  return request('/system/models/datasets', { method: 'POST', body: formData })
}

/** GET /system/models/training-jobs — 训练作业列表 */
export async function listTrainingJobs() {
  return request('/system/models/training-jobs')
}

/** POST /system/models/training-jobs — 提交微调作业（参数由服务端白名单校验） */
export async function submitTrainingJob(payload) {
  return request('/system/models/training-jobs', { method: 'POST', body: payload })
}

/** GET /system/models/training-jobs/:jobId — 作业详情（状态/进度/消息） */
export async function getTrainingJob(jobId) {
  return request(`/system/models/training-jobs/${encodeURIComponent(jobId)}`)
}

/** GET /system/models/artifacts — 已登记的模型产物（含指纹与评估指标） */
export async function listModelArtifacts() {
  return request('/system/models/artifacts')
}

/**
 * POST /system/models/artifacts/:version/activate — 启用某个模型产物。
 *
 * 启用即将全局 `ai_model_path` 指向该产物；切回其它版本即为回滚。
 */
export async function activateModelArtifact(version) {
  return request(`/system/models/artifacts/${encodeURIComponent(version)}/activate`, { method: 'POST' })
}

/** POST /system/models/artifacts/:version/export-onnx — 导出 ONNX（随产物交付，加速推理） */
export async function exportModelOnnx(version, quantize = '') {
  const suffix = quantize ? `?quantize=${encodeURIComponent(quantize)}` : ''
  return request(`/system/models/artifacts/${encodeURIComponent(version)}/export-onnx${suffix}`, { method: 'POST' })
}

/**
 * GET /system/models/artifacts/:version/onnx/download — 把已导出的 ONNX 包作为**附件**下载。
 *
 * 为什么导出要顺带下载：产物目录在服务端（容器内路径），界面不给路径也没法让用户自己取；
 * 所以导出功能的交付形态统一为“附件下载到本地”（浏览器拿 Content-Disposition 落盘）。
 */
export function getOnnxDownloadUrl(version, quantize = '') {
  const suffix = quantize ? `?quantize=${encodeURIComponent(quantize)}` : ''
  return `${API_BASE}/system/models/artifacts/${encodeURIComponent(version)}/onnx/download${suffix}`
}

// ============================================================
// 认证
// ============================================================

/** POST /auth/login — 用户登录 */
export async function login(username, password) {
  const data = await request('/auth/login', {
    method: 'POST',
    body: { username, password },
  })
  if (data?.token) setAuthToken(data.token)
  return data
}

/** GET /auth/me — 获取当前用户信息 */
export async function fetchCurrentUser() {
  return request('/auth/me')
}

/**
 * A-09：POST /auth/password — 修改自身口令（首登强制改密落地端点）。
 * 成功后服务端签发新会话令牌，这里同步替换本地凭据。
 */
export async function changePassword(currentPassword, newPassword) {
  const data = await request('/auth/password', {
    method: 'POST',
    body: { currentPassword, newPassword },
  })
  if (data?.token) setAuthToken(data.token)
  return data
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
    { id: "8.1.4.1", name: "安全计算环境-身份鉴别", status: "符合", severity: "高危" },
    { id: "8.1.4.2", name: "安全计算环境-访问控制", status: "部分符合", severity: "高危" },
    { id: "8.1.4.3", name: "安全计算环境-安全审计", status: "符合", severity: "中危" },
    { id: "8.1.4.4", name: "安全计算环境-入侵防范", status: "不符合", severity: "严重" },
    { id: "8.1.4.7", name: "安全计算环境-数据完整性", status: "未覆盖", severity: "高危" },
    { id: "8.1.4.10", name: "安全计算环境-剩余信息保护", status: "未覆盖", severity: "低危" },
  ],
}
// ============================================================
// AI Copilot（对话式安全助手）
// ============================================================

/** GET /ai/copilot/status — 助手是否可用（取决于大模型是否已配置） */
export async function getCopilotStatus() {
  return request('/ai/copilot/status')
}

/**
 * POST /ai/copilot/chat — 对话一次。
 *
 * 只发送页面与资源类型/id（上下文由服务端按 id 取数、带租户过滤），
 * 不要在前端拼接业务数据，避免越权与把不可信文本喂给模型。
 */
export async function copilotChat(payload) {
  return request('/ai/copilot/chat', { method: 'POST', body: payload })
}

/**
 * POST /ai/copilot/chat/stream — SSE 流式对话（实现见 ./copilotStream）。
 *
 * 从这里统一 re-export：Copilot 相关的网络入口都收敛在 client.js，
 * hook/组件只 import 本模块，测试也只需 mock 这一个模块。
 */
export { streamCopilotChat, streamCopilotChatUpload, requireAttachmentSizeWithinLimit, CHAT_ATTACHMENT_ACCEPT } from './copilotStream'

/**
 * POST /ai/copilot/actions/{proposalId}/confirm — 用户点「确认执行」。
 *
 * 执行的是服务端在提案时冻结的参数，不是本次请求里的任何内容；重复确认由服务端返回 409。
 *
 * @param {string} proposalId 提案 id（来自 /chat 的 proposedAction，不来自模型）
 * @returns {Promise<{executed: boolean, targetCount: number, results: Array}>}
 */
export async function confirmCopilotAction(proposalId) {
  return request(`/ai/copilot/actions/${encodeURIComponent(proposalId)}/confirm`, { method: 'POST' })
}

/**
 * POST /ai/copilot/actions/{proposalId}/cancel — 用户点「取消」（204）。
 *
 * 只撤回一次尚未执行的授权；已执行 / 已取消由服务端返回 409。
 *
 * @param {string} proposalId 提案 id
 */
export async function cancelCopilotAction(proposalId) {
  return request(`/ai/copilot/actions/${encodeURIComponent(proposalId)}/cancel`, { method: 'POST' })
}

/**
 * 续聊时只提交 conversationId，**不上传对话内容**。
 *
 * 对话历史以服务端存储为真相源：客户端若能上传历史，就可以伪造 assistant 消息
 * 污染模型上下文。因此 payload 里不应出现 history/content 字段。
 *
 * V36 工具栏三参（全部可选）：
 * - mode：编排模式（'single'/'deep'）；服务端对非白名单角色忽略 deep，续聊以会话持久化值为准；
 * - hitl：人机协同开关（true=默认确认闸门；false=安全清单动作自动确认一次，硬底线不变）；
 * - channelId：模型通道 id（null=默认全局配置）。
 */
export function buildCopilotChatPayload({
  page, resourceType, resourceId, conversationId, question, agentId,
  mode, hitl, channelId,
}) {
  return {
    page,
    resourceType,
    resourceId,
    conversationId: conversationId || null,
    question,
    // 智能体 id（risk/compliance/remediation）；空值时后端回退默认角色
    agentId: agentId || null,
    mode: mode || null,
    // 布尔原样下发：false 必须显式到达服务端（undefined 会被「|| true」式缺省吞掉）
    hitl: hitl === undefined ? true : Boolean(hitl),
    channelId: channelId || null,
  }
}

/** GET /ai/copilot/conversations — 我的会话列表（仅本人；历史关闭时服务端返回空） */
export async function listCopilotConversations(limit, filters = {}) {
  const params = new URLSearchParams()
  if (limit) params.set('limit', encodeURIComponent(limit))
  if (filters.resourceType) params.set('resourceType', filters.resourceType)
  if (filters.resourceId) params.set('resourceId', filters.resourceId)
  if (filters.q) params.set('q', filters.q)
  const query = params.toString()
  const data = await request(`/ai/copilot/conversations${query ? '?' + query : ''}`)
  return data?.items || []
}

/**
 * GET /ai/copilot/actions — 当前用户待确认的动作提案（仅 PENDING 且未过期）。
 *
 * 对话历史只保留 `{role, content}`，内联在消息上的提案随刷新丢失；抽屉打开时用它把仍待确认
 * 的提案取回来，字段与 `/chat` 的 `proposedAction` 同形，可直接复用确认卡片。
 *
 * @returns {Promise<Array>} 待确认提案列表；没有时为空数组
 */
export async function listCopilotActions() {
  const data = await request('/ai/copilot/actions')
  return data?.items || []
}

/** GET /ai/copilot/conversations/{id} — 会话详情（含消息，按时间升序） */
export async function getCopilotConversation(id) {
  return request(`/ai/copilot/conversations/${encodeURIComponent(id)}`)
}

/** DELETE /ai/copilot/conversations/{id} — 删除单个会话（越权/不存在返回 404） */
export async function deleteCopilotConversation(id) {
  return request(`/ai/copilot/conversations/${encodeURIComponent(id)}`, { method: 'DELETE' })
}

/** DELETE /ai/copilot/conversations — 清空我的全部会话 */
export async function clearCopilotConversations() {
  return request('/ai/copilot/conversations', { method: 'DELETE' })
}

// ============================================================
// AI 修复建议草稿（草稿域：与业务数据物理隔离，审核不回写）
// ============================================================

/** GET /ai/remediation-drafts/status — 功能是否可用（总开关 + 大模型是否已配置） */
export async function getRemediationStatus() {
  return request('/ai/remediation-drafts/status')
}

/**
 * POST /ai/findings/{findingId}/remediation-drafts — 生成一份修复建议草稿。
 *
 * 消耗大模型额度，服务端按用户限流（超限 429）。只提交 findingId，
 * 上下文由服务端按 id 现取（带租户过滤）。
 */
export async function createRemediationDraft(findingId) {
  return request(`/ai/findings/${encodeURIComponent(findingId)}/remediation-drafts`, { method: 'POST' })
}

/** GET /ai/remediation-drafts — 我的草稿箱（仅本人；列表项**不含正文**） */
export async function listRemediationDrafts({ status, limit } = {}) {
  const params = new URLSearchParams()
  if (status) params.set('status', status)
  if (limit) params.set('limit', String(limit))
  const query = params.toString()
  const data = await request(`/ai/remediation-drafts${query ? `?${query}` : ''}`)
  return data?.items || []
}

/** GET /ai/remediation-drafts/{id} — 草稿详情（含正文） */
export async function getRemediationDraft(id) {
  return request(`/ai/remediation-drafts/${encodeURIComponent(id)}`)
}

/** PUT /ai/remediation-drafts/{id} — 人工修正正文（仅 DRAFT 状态可改） */
export async function updateRemediationDraft(id, content) {
  return request(`/ai/remediation-drafts/${encodeURIComponent(id)}`, { method: 'PUT', body: { content } })
}

/**
 * POST /ai/remediation-drafts/{id}/review — 人工审核（认可/驳回）。
 *
 * 只改草稿自身状态：**不会**调用复核/复测接口，也不会改变风险发现的状态。
 */
export async function reviewRemediationDraft(id, decision, comment) {
  return request(`/ai/remediation-drafts/${encodeURIComponent(id)}/review`, {
    method: 'POST',
    body: { decision, comment },
  })
}

/** DELETE /ai/remediation-drafts/{id} — 删除草稿 */
export async function deleteRemediationDraft(id) {
  return request(`/ai/remediation-drafts/${encodeURIComponent(id)}`, { method: 'DELETE' })
}
// ============================================================
// 系统设置与用户管理（仅管理员）
// ============================================================

/** GET /system/settings — 系统运行配置（Token 有效期 / 审计开关 / JWT 密钥是否已配置） */
export async function getSystemSettings() {
  return request('/system/settings')
}

/**
 * PUT /system/settings — 更新系统运行配置。
 *
 * 服务端只接受白名单键（token_hours、audit_log_enabled），其余键会被拒绝。
 */
export async function updateSystemSettings(payload) {
  return request('/system/settings', { method: 'PUT', body: payload })
}

/**
 * GET /system/libpack — 当前生效的离线库包（规则库/特征库）版本信息（仅管理员）。
 *
 * 返回的是服务端读 manifest 得到的「声明值」+ 目录实测得到的「磁盘值」：
 * 两者不一致（例如库里文件被手工替换过）时页面才能看出来，所以页面不要只展示版本号。
 */
export async function getLibpackInfo() {
  return request('/system/libpack')
}

/**
 * GET /system/rulehub/status — 规则库/特征库中心状态（仅管理员）。
 *
 * 返回本地 libpack 生效信息（local）、RuleHub 各通道远端版本（channels）、
 * 扫描服务侧更新任务状态（scanner.updateState）。规则中心未部署/不可达时降级。
 */
/**
 * GET /enterprise/capabilities - 能力中心聚合（智能体/知识资产/技能三域）。
 * 返回 { agent: {...}, knowledge: {...}, skills: {...} }。
 */
/**
 * GET /system/copilot-knowledge — Copilot 知识库正文（仅管理员）。
 * 返回 { content, version, source: 'db'|'packaged', updatedAt, maxChars }。
 */
/**
 * POST /system/intel/collect — 手动触发一次情报采集（仅管理员，异步触发）。
 * 扫描服务侧耗时不可控，接口只表示「已触发」，进度查 collectIntelStatus。
 */
export async function collectIntel() {
  return request('/system/intel/collect', { method: 'POST' })
}

/** GET /system/intel/collect-status — 采集进度与最近一次结果（仅管理员）。 */
/**
 * GET /system/intel/sources — 情报源清单（仅管理员）。
 * 每项含 { id, name, enabled, configured, url_env, base_url, note }；
 * 国内源（CNNVD/CNVD）默认 enabled=false，配置数据接口后才启用。
 */
export async function getIntelSources() {
  return request('/system/intel/sources')
}

export async function collectIntelStatus() {
  return request('/system/intel/collect-status')
}

export async function getCopilotKnowledge() {
  return request('/system/copilot-knowledge')
}

/**
 * PUT /system/copilot-knowledge — 保存在线编辑版（仅管理员）。
 * 版本号从正文的 `version:` 行解析；内容变了但版本没变时后端拒绝（保归因）。
 */
export async function updateCopilotKnowledge(content) {
  return request('/system/copilot-knowledge', { method: 'PUT', body: { content } })
}

/** POST /system/copilot-knowledge/restore — 恢复打包默认（仅管理员）。 */
export async function restoreCopilotKnowledge() {
  return request('/system/copilot-knowledge/restore', { method: 'POST' })
}

export async function getCapabilities() {
  return request('/enterprise/capabilities')
}

export async function getRulehubStatus() {
  return request('/system/rulehub/status')
}

/**
 * POST /system/rulehub/update — 人工触发一次在线更新（仅管理员，异步执行）。
 *
 * @param {string[]} channels RuleHub 通道名列表（如 ['platform','trivy-db']）；
 *                            缺省由扫描服务更新全部有版本的通道
 * @param {object} [options] { force: boolean } 本地版本一致也重新应用
 * @returns {Promise<object>} { status: 'running', channels: [...] }
 */
export async function triggerRulehubUpdate(channels, options = {}) {
  const body = {}
  if (Array.isArray(channels) && channels.length > 0) body.channels = channels
  if (options.force) body.force = true
  return request('/system/rulehub/update', { method: 'POST', body })
}

/**
 * GET /system/permissions — 角色权限矩阵（仅管理员）。
 *
 * 返回 `{catalog, grants: {ADMIN, USER}, adminAlwaysAll}`。catalog 与 grants 刻意
 * **不过滤** `enabled=false` 的权限：保存是覆盖式写入，若界面把停用项藏起来，
 * 这些授权行会在保存时被静默删除（那是数据丢失，不是停用）。
 */
export async function getPermissions() {
  return request('/system/permissions')
}

/**
 * PUT /system/permissions/{roleCode} — 覆盖式保存某角色的权限（仅管理员）。
 *
 * @param {string} roleCode 角色（ADMIN / USER）
 * @param {string[]} permissions 该角色保存后应拥有的**完整**权限数组（空数组=全部回收）；
 *   不能只传增量，否则未列出的授权会被删掉
 */
export async function saveRolePermissions(roleCode, permissions) {
  return request(`/system/permissions/${encodeURIComponent(roleCode)}`, {
    method: 'PUT',
    body: { permissions },
  })
}

/** GET /system/users — 用户列表（仅管理员；不下发口令哈希） */
export async function listUsers() {
  const data = await request('/system/users')
  return data || []
}

/**
 * POST /system/users — 新建用户（仅管理员，口令落库前由服务端哈希）。
 *
 * @param {object} user {username, password, displayName, roles?: string[], role?: string, enabled?}
 *   `roles` 为完整角色集合（可多选）；显式空数组是 400（服务端不会静默退回 USER）。
 *   只传旧字段 `role` 时服务端按单角色回退，兼容旧客户端。
 */
export async function createUser(user) {
  const body = { ...user }
  if (Array.isArray(user?.roles)) body.roles = [...user.roles]
  return request('/system/users', { method: 'POST', body })
}

/**
 * PUT /system/users/:id — 更新用户（仅管理员）；password 留空表示不修改口令。
 *
 * @param {object} patch 可含 displayName / role / roles / enabled / password；
 *   `roles` 存在时权威（整组替换关联表），否则回退单值 `role`
 */
export async function updateUser(id, patch) {
  const body = { ...patch }
  if (Array.isArray(patch?.roles)) body.roles = [...patch.roles]
  return request(`/system/users/${encodeURIComponent(id)}`, { method: 'PUT', body })
}

// ============================================================
// 审计中心（2026-12-17 P1：服务端分页 + 动作字典 + detail 检索）
// ============================================================

/**
 * GET /audit/search — 服务端过滤 + 分页的审计查询（仅管理员）。
 *
 * @param {object} filters 过滤器：action（精确动作名）/ targetType / q（detail_json 包含）；
 *   page 从 0 开始；pageSize 服务端钳制到 [1, 500]
 * @returns {Promise<{items: Array, total: number, page: number, pageSize: number}>}
 *   items 元素与旧 GET /audit 一致（含 detail）
 */
export async function searchAuditLogs(filters = {}) {
  const params = new URLSearchParams()
  if (filters.action) params.set('action', filters.action)
  if (filters.targetType) params.set('targetType', filters.targetType)
  if (filters.q) params.set('q', filters.q)
  params.set('page', String(filters.page ?? 0))
  params.set('pageSize', String(filters.pageSize ?? 20))
  return request(`/audit/search?${params.toString()}`)
}

/**
 * GET /audit/actions — 动作字典：库里真实存在的动作名 + 条数（仅管理员）。
 *
 * 为什么不写成前端常量：动作名由各业务模块写入（74 种且会增长），写死任何清单都会
 * 重演「下拉选项与真实动作名大面积错位」——选中即空表。
 *
 * @returns {Promise<Array<{action: string, count: number}>>} 按条数降序
 */
export async function fetchAuditActions() {
  const data = await request('/audit/actions')
  return Array.isArray(data) ? data : []
}

// ============================================================
// 证据中心（按项目打包导出）
// ============================================================

/** GET /evidence — 证据清单（按项目汇总报告与 SBOM；仅当前租户） */
export async function fetchEvidenceSummary() {
  const data = await request('/evidence')
  return data || []
}


// ============================================================
// 客户维度 & 综合报告 API（合并修复）
// ============================================================

/**
 * POST /projects/{id}/reports/composite — 生成综合报告（技术检测 × 检测表）。
 * 口径在扫描服务侧；前端只做编排触发。下载复用 getReportDownloadUrl。
 */
export async function generateCompositeReport(projectId, payload) {
  return request(`/projects/${encodeURIComponent(projectId)}/reports/composite`, { method: 'POST', body: payload })
}

/**
 * POST /projects/{id}/reports — 按该项目最近一次已完成扫描生成标准报告。
 *
 * 请求体：{ formats: ['html', 'json', ...] }。后端对失败格式返回 failures（例如
 * PDF 缺 Playwright），其余成功项照常登记；前端必须把 failures 展示给用户，
 * 不能把部分失败当成功。报告行下载复用 getReportDownloadUrl。
 */
export async function generateProjectReport(projectId, payload) {
  return request(`/projects/${encodeURIComponent(projectId)}/reports`, { method: 'POST', body: payload })
}

export async function fetchCustomers() {
  const data = await request('/customers')
  return data || []
}

export async function fetchCustomer(id) {
  return request(`/customers/${encodeURIComponent(id)}`)
}

export async function createCustomer(payload) {
  return request('/customers', { method: 'POST', body: payload })
}

export async function updateCustomer(id, patch) {
  return request(`/customers/${encodeURIComponent(id)}`, { method: 'PATCH', body: patch })
}

export async function deleteCustomer(id, { cascade = false } = {}) {
  const query = cascade ? '?cascade=true' : ''
  return request(`/customers/${encodeURIComponent(id)}${query}`, { method: 'DELETE' })
}

/** 把已有软件（project）挂到客户下（登记客户资产）。 */
export async function linkSoftwareToCustomer(customerId, projectId) {
  return request(`/customers/${encodeURIComponent(customerId)}/softwares`, {
    method: 'POST',
    body: { projectId },
  })
}

/**
 * POST /customers/{id}/report（客户维度 P2）：生成客户整体报告
 * （N 软件技术评估 + 1 管理评估）。assessmentId 可空 → 后端取最新客户级管理评估。
 */
export async function generateCustomerReport(customerId, payload) {
  return request(`/customers/${encodeURIComponent(customerId)}/report`, {
    method: 'POST',
    body: payload || {},
  })
}
