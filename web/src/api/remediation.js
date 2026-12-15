import request from '../sdk/request'

/**
 * 整改计划 API（P1-2，业务域 /api/remediation-plans）。
 *
 * 独立成模块（不改 api/client.js）：与 findingSearch/score 模块一致，直接使用
 * sdk/request 这一请求原语，并把服务端中文可读消息提到 err.message、保留 status。
 */
async function remediationRequest(config) {
  try {
    const res = await request(config)
    return res.data
  } catch (err) {
    const message =
      err.response?.data?.message ||
      err.response?.data?.error ||
      err.message ||
      '整改计划请求失败'
    const error = new Error(message)
    error.status = err.response?.status
    error.response = err.response
    throw error
  }
}

/**
 * GET /remediation-plans — 整改计划列表与管理计数。
 *
 * @param {object} filters { projectId?, status?, overdue? }；
 *   overdue 只接受 true（与后端 Boolean 参数一致），空值不进 query。
 * @returns {Promise<{items: Array, total: number, byStatus: object, overdue: number, matched: number}>}
 */
export async function listRemediationPlans(filters = {}) {
  const params = {}
  if (filters.projectId !== undefined && filters.projectId !== null && String(filters.projectId).trim() !== '') {
    params.projectId = filters.projectId
  }
  if (filters.status) params.status = filters.status
  if (filters.overdue === true || filters.overdue === 'true') params.overdue = true
  const data = await remediationRequest({
    method: 'get',
    url: '/remediation-plans',
    params,
  })
  return {
    items: Array.isArray(data?.items) ? data.items : [],
    total: Number(data?.total ?? 0) || 0,
    byStatus: data?.byStatus && typeof data.byStatus === 'object' ? data.byStatus : {},
    overdue: Number(data?.overdue ?? 0) || 0,
    matched: Number(data?.matched ?? 0) || 0,
  }
}

/**
 * POST /remediation-plans — 新建整改计划（初始状态固定 OPEN）。
 *
 * 写操作要求 remediation:manage；可选 findingId/assetId 由调用方决定是否提供。
 */
export async function createRemediationPlan(body) {
  return remediationRequest({
    method: 'post',
    url: '/remediation-plans',
    data: body,
  })
}

/**
 * PUT /remediation-plans/{id} — 编辑计划内容。
 *
 * 只提交 title/strategy/owner/dueDate/measures；归属与状态由状态推进接口维护。
 */
export async function updateRemediationPlan(id, body) {
  return remediationRequest({
    method: 'put',
    url: `/remediation-plans/${encodeURIComponent(id)}`,
    data: body,
  })
}

/**
 * POST /remediation-plans/{id}/status — 推进状态。
 *
 * body: { status, verificationNote? }；进入 DONE/VERIFIED 时必须提供非空说明。
 */
export async function changeRemediationPlanStatus(id, body) {
  return remediationRequest({
    method: 'post',
    url: `/remediation-plans/${encodeURIComponent(id)}/status`,
    data: body,
  })
}
