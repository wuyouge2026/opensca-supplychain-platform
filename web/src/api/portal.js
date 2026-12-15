import request from '../sdk/request'

/**
 * 客户门户只读 API（/api/portal/**）。
 *
 * 门户端点不接收 customerId：服务端从当前会话用户（sys_user.customer_id）推导绑定客户，
 * 前端也不传任何客户参数，避免出现"改个参数就看别的客户"的错觉。
 * 这里独立成模块（不改 api/client.js），使用与全站相同的 sdk request（自动带 token）。
 */

async function portalRequest(config) {
  try {
    const res = await request(config)
    return res.data
  } catch (err) {
    // 与其它 API 模块一致：把服务端中文可读消息（未绑定客户 403 等）提到 err.message，
    // 并保留 status，页面可区分 403/404 与普通网络错误。
    const message =
      err.response?.data?.message ||
      err.response?.data?.error ||
      err.message ||
      '请求失败'
    const error = new Error(message)
    error.status = err.response?.status
    error.response = err.response
    throw error
  }
}

/** GET /portal/overview — 客户名 + 项目数 + 未关闭风险（按严重度）+ 报告数 */
export async function fetchPortalOverview() {
  return portalRequest({ method: 'get', url: '/portal/overview' })
}

/** GET /portal/projects — 绑定客户的项目列表（含未关闭风险数与最近扫描时间） */
export async function fetchPortalProjects() {
  const data = await portalRequest({ method: 'get', url: '/portal/projects' })
  return Array.isArray(data) ? data : []
}

/** GET /portal/projects/:id/findings — 项目下只读风险列表（可选 severity 过滤） */
export async function fetchPortalProjectFindings(projectId, severity) {
  const params = {}
  if (severity) params.severity = severity
  const data = await portalRequest({
    method: 'get',
    url: `/portal/projects/${encodeURIComponent(projectId)}/findings`,
    params,
  })
  return Array.isArray(data) ? data : []
}

/** GET /portal/reports — 绑定客户的报告列表 */
export async function fetchPortalReports() {
  const data = await portalRequest({ method: 'get', url: '/portal/reports' })
  return Array.isArray(data) ? data : []
}

/** 门户报告下载地址（令牌走 Authorization 头，不拼进 URL）。 */
export function getPortalReportDownloadUrl(reportId) {
  return `/api/portal/reports/${encodeURIComponent(reportId)}/download`
}

/**
 * 下载门户报告：用 sdk request（带 Authorization 头）取 blob 后落盘。
 * 下载前服务端会再次按会话绑定客户校验归属（跨客户 id → 404）。
 */
export async function downloadPortalReport(reportId, filename) {
  const res = await request({
    method: 'get',
    url: `/portal/reports/${encodeURIComponent(reportId)}/download`,
    responseType: 'blob',
  })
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
