import request from '../sdk/request'

/**
 * 项目例外审批 API（2026-12-19 P2-b，独立模块不改 api/client.js）。
 *
 * 与 api/stages.js 同一口径：把服务端中文可读消息提到 err.message 并保留 status。
 * 创建与撤销是 ADMIN 专属（后端 AdminGuard）；普通用户只读列表。
 */
async function exceptionRequest(config) {
  try {
    const res = await request(config)
    return res.data
  } catch (err) {
    const message =
      err.response?.data?.message ||
      err.response?.data?.error ||
      err.message ||
      '例外审批加载失败'
    const error = new Error(message)
    error.status = err.response?.status
    error.response = err.response
    throw error
  }
}

/**
 * GET /projects/:projectId/exceptions — 例外列表（含已过期标记）。
 *
 * 到期复核是读路径惰性写回：返回时 valid_until 已过的 ACTIVE 行已被服务端置为 EXPIRED
 * 并留痕（EXCEPTION_EXPIRED），前端拿到即是复核后的状态。
 *
 * @param {string|number} projectId 项目 ID
 * @returns {Promise<object>} { projectId, projectName, items: [{ id, projectId, findingId,
 *   riskLevel, reason, compensation, approver, validUntil, expired, status, createdBy, createdAt }] }
 */
export async function fetchProjectExceptions(projectId) {
  return exceptionRequest({
    method: 'get',
    url: `/projects/${encodeURIComponent(projectId)}/exceptions`,
  })
}

/**
 * POST /projects/:projectId/exceptions — 创建例外（ADMIN 专属）。
 *
 * @param {string|number} projectId 项目 ID
 * @param {{findingId?: number|string|null, riskLevel: string, reason: string,
 *          compensation: string, approver: string, validUntil: string}} body
 *   validUntil 为 YYYY-MM-DD（含当日）
 * @returns {Promise<object>} 创建后的例外行
 */
export async function createProjectException(projectId, body) {
  return exceptionRequest({
    method: 'post',
    url: `/projects/${encodeURIComponent(projectId)}/exceptions`,
    data: body,
  })
}

/**
 * POST /projects/:projectId/exceptions/:exceptionId/revoke — 撤销例外（ADMIN 专属）。
 *
 * REVOKED 是终态；重复撤销 409（服务端 StateConflictException）。
 *
 * @param {string|number} projectId 项目 ID
 * @param {string|number} exceptionId 例外 ID
 * @returns {Promise<object>} { id, status: 'REVOKED' }
 */
export async function revokeProjectException(projectId, exceptionId) {
  return exceptionRequest({
    method: 'post',
    url: `/projects/${encodeURIComponent(projectId)}/exceptions/${exceptionId}/revoke`,
  })
}

/** 例外状态 → 展示口径（chip 颜色 + 中文文案）。 */
export const EXCEPTION_STATUS_META = {
  ACTIVE: { label: '生效中', color: 'success' },
  EXPIRED: { label: '已到期', color: 'default' },
  REVOKED: { label: '已撤销', color: 'error' },
}

/** 风险等级 → 中文文案。 */
export const RISK_LEVEL_LABELS = {
  critical: '严重',
  high: '高危',
  medium: '中危',
  low: '低危',
}
