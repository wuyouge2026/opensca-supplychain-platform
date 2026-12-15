import request from '../sdk/request'

/**
 * 统一项目风险评分 API（独立模块，不改 api/client.js）。
 *
 * 与门户模块一致：把服务端中文可读消息提到 err.message，并保留 status，
 * 页面据此区分 404/403 与普通网络错误。
 */
async function scoreRequest(config) {
  try {
    const res = await request(config)
    return res.data
  } catch (err) {
    const message =
      err.response?.data?.message ||
      err.response?.data?.error ||
      err.message ||
      '风险评分加载失败'
    const error = new Error(message)
    error.status = err.response?.status
    error.response = err.response
    throw error
  }
}

/**
 * GET /projects/:projectId/risk-score — 一个项目的统一风险分（0-100，越大越危险）+ 等级 + 分解。
 *
 * @param {string|number} projectId 项目 ID
 * @returns {Promise<object>} { projectId, score, level, basis, weights, technical, management, generatedAt }
 */
export async function fetchProjectRiskScore(projectId) {
  return scoreRequest({
    method: 'get',
    url: `/projects/${encodeURIComponent(projectId)}/risk-score`,
  })
}
