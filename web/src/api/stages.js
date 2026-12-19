import request from '../sdk/request'

/**
 * 项目七阶段编排 API（2026-12-18 P0 编排骨架，独立模块不改 api/client.js）。
 *
 * 与 api/score.js 同一口径：把服务端中文可读消息提到 err.message 并保留 status，
 * 页面据此区分 404（项目不存在/跨租户）与普通网络错误。
 */
async function stageRequest(config) {
  try {
    const res = await request(config)
    return res.data
  } catch (err) {
    const message =
      err.response?.data?.message ||
      err.response?.data?.error ||
      err.message ||
      '阶段时间线加载失败'
    const error = new Error(message)
    error.status = err.response?.status
    // 门禁 409（P1）：保留完整 gate 结构 {passed, failures:[{rule, message}]}，
    // 时间线把失败规则整列渲染，不只第一条
    error.gate = err.response?.data?.gate || null
    error.response = err.response
    throw error
  }
}

/**
 * GET /projects/:projectId/stages — 七阶段时间线（含每阶段 dataSummary）。
 *
 * 存量项目（七阶段实例化之前创建的）首次访问时由服务端惰性补齐。
 *
 * @param {string|number} projectId 项目 ID
 * @returns {Promise<object>} { projectId, projectName, items: [{ stageNo, stageKey, stageName,
 *   status, owner, note, startedAt, completedAt, dataSummary }] }
 */
export async function fetchProjectStages(projectId) {
  return stageRequest({
    method: 'get',
    url: `/projects/${encodeURIComponent(projectId)}/stages`,
  })
}

/**
 * POST /projects/:projectId/stages/:stageNo/status — 推进阶段状态（需 project:edit）。
 *
 * P0 最小状态机：PENDING→IN_PROGRESS→COMPLETED；任意→BLOCKED；BLOCKED→IN_PROGRESS；
 * COMPLETED 终态；前序阶段未全部 COMPLETED 时 409（顺序门禁）。
 *
 * P1 数据门禁：COMPLETED 前按阶段准出条件判定（资产/扫描/SBOM/报告/整改/哈希），
 * 未过时 409 且 err.gate = {passed:false, failures:[{rule, message}]}（全量失败规则）。
 *
 * @param {string|number} projectId 项目 ID
 * @param {number} stageNo 阶段号 1..7
 * @param {{status: string, owner?: string, note?: string}} body 目标状态与可选 owner/note
 * @returns {Promise<object>} 推进后的阶段行
 */
export async function advanceProjectStage(projectId, stageNo, body) {
  return stageRequest({
    method: 'post',
    url: `/projects/${encodeURIComponent(projectId)}/stages/${stageNo}/status`,
    data: body,
  })
}

/**
 * GET /projects/:projectId/stages/:stageNo/evidence — 阶段证据列表（登录用户可读）。
 *
 * @param {string|number} projectId 项目 ID
 * @param {number} stageNo 阶段号 1..7
 * @returns {Promise<object>} { projectId, stageNo, projectName, items: [{ id, stageNo,
 *   evidenceType, fileOrLink, sha256, description, createdBy, createdAt }] }
 */
export async function listStageEvidence(projectId, stageNo) {
  return stageRequest({
    method: 'get',
    url: `/projects/${encodeURIComponent(projectId)}/stages/${stageNo}/evidence`,
  })
}

/**
 * GET /projects/:projectId/stages/:stageNo/evidence/:evidenceId/download — 下载上传型证据。
 *
 * 服务端流式回读 MinIO（Content-Disposition: attachment）；令牌走 Authorization 头，
 * 因此用 sdk request 拉 blob 后落盘，不把 token 拼进 URL。链接型证据服务端 400。
 *
 * @param {string|number} projectId 项目 ID
 * @param {number} stageNo 阶段号
 * @param {string|number} evidenceId 证据 ID
 * @param {string} [filename] 落盘文件名（默认取对象键尾段）
 */
export async function downloadStageEvidence(projectId, stageNo, evidenceId, filename) {
  let res
  try {
    res = await request({
      method: 'get',
      url: `/projects/${encodeURIComponent(projectId)}/stages/${stageNo}/evidence/${encodeURIComponent(evidenceId)}/download`,
      responseType: 'blob',
    })
  } catch (err) {
    const message =
      err.response?.data?.message ||
      err.response?.data?.error ||
      err.message ||
      '证据下载失败'
    const error = new Error(message)
    error.status = err.response?.status
    error.response = err.response
    throw error
  }
  const blob = res.data
  const objectUrl = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = objectUrl
  if (filename) link.download = filename
  document.body.appendChild(link)
  link.click()
  link.remove()
  URL.revokeObjectURL(objectUrl)
}

/**
 * POST /projects/:projectId/stages/:stageNo/evidence — 手工登记链接型证据（需 project:edit）。
 *
 * @param {string|number} projectId 项目 ID
 * @param {number} stageNo 阶段号
 * @param {{link: string, description?: string}} body 链接必填，说明可选
 * @returns {Promise<object>} 登记后的证据元数据
 */
export async function addStageEvidenceLink(projectId, stageNo, body) {
  return stageRequest({
    method: 'post',
    url: `/projects/${encodeURIComponent(projectId)}/stages/${stageNo}/evidence`,
    data: body,
  })
}

/**
 * POST /projects/:projectId/stages/:stageNo/evidence — 上传文件型证据（multipart，需 project:edit）。
 *
 * 后端按 consumes 分流（2026-12-19 P3 修复）：multipart 走 MinIO evidence/{tenant}/{project}/{stage}/，
 * 上传时点流式计算 SHA-256 落库。
 *
 * @param {string|number} projectId 项目 ID
 * @param {number} stageNo 阶段号
 * @param {File} file 证据文件（必填，≤20MB）
 * @param {string} [description] 可选说明
 * @returns {Promise<object>} 登记后的证据元数据
 */
export async function addStageEvidenceFile(projectId, stageNo, file, description) {
  const form = new FormData()
  form.append('file', file)
  if (description) form.append('description', description)
  return stageRequest({
    method: 'post',
    url: `/projects/${encodeURIComponent(projectId)}/stages/${stageNo}/evidence`,
    data: form,
    headers: { 'Content-Type': 'multipart/form-data' },
  })
}

/**
 * DELETE /projects/:projectId/stages/:stageNo/evidence/:evidenceId — 删除证据（创建者或 ADMIN）。
 *
 * @param {string|number} projectId 项目 ID
 * @param {number} stageNo 阶段号
 * @param {string|number} evidenceId 证据 ID
 * @returns {Promise<object>} { evidenceId, deleted: true }
 */
export async function deleteStageEvidence(projectId, stageNo, evidenceId) {
  return stageRequest({
    method: 'delete',
    url: `/projects/${encodeURIComponent(projectId)}/stages/${stageNo}/evidence/${encodeURIComponent(evidenceId)}`,
  })
}
