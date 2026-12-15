import request from '../sdk/request'

/**
 * 风险中心服务端分页 API（/api/findings/search、/api/findings/summary）。
 *
 * 独立成模块（不改 api/client.js）：client.js 里的 fetchFindings 仍是全量列表，
 * 供扫描结果页等继续使用；本模块只承载风险中心的分页搜索与统计两个新端点。
 *
 * 与 portal/score 模块一致：把服务端中文可读消息提到 err.message，并保留 status，
 * 页面据此区分 403/404 与普通网络错误。
 */
async function findingSearchRequest(config) {
  try {
    const res = await request(config)
    return res.data
  } catch (err) {
    const message =
      err.response?.data?.message ||
      err.response?.data?.error ||
      err.message ||
      '风险数据加载失败'
    const error = new Error(message)
    error.status = err.response?.status
    error.response = err.response
    throw error
  }
}

/** /findings/search 支持的过滤参数（其余调用方传入的键一律不进 query，防误传）。 */
const SEARCH_FILTER_KEYS = ['projectId', 'severity', 'status', 'scanTaskId', 'customerId', 'assetId', 'keyword']

/**
 * GET /findings/search — 服务端分页搜索风险。
 *
 * @param {object} filters {
 *   page: 1 起始页码, pageSize: 每页条数（服务端 clamp 到 200）,
 *   projectId, severity, status, scanTaskId, customerId, assetId, keyword
 * }（camelCase；空值不进 query）
 * @returns {Promise<{items: Array, total: number, page: *, pageSize: *}>}
 *   items/total 缺失时归一化为 []/0，页面无需各自兜底。
 */
export async function searchFindings(filters = {}) {
  const params = {}
  if (filters.page !== undefined && filters.page !== null) params.page = filters.page
  if (filters.pageSize !== undefined && filters.pageSize !== null) params.pageSize = filters.pageSize
  for (const key of SEARCH_FILTER_KEYS) {
    const value = filters[key]
    if (value !== undefined && value !== null && String(value).trim() !== '') params[key] = value
  }
  const data = await findingSearchRequest({ method: 'get', url: '/findings/search', params })
  return {
    items: Array.isArray(data?.items) ? data.items : [],
    total: Number(data?.total ?? 0) || 0,
    page: data?.page,
    pageSize: data?.pageSize,
  }
}

/**
 * GET /findings/summary — 风险统计（bySeverity 桶只含未关闭条目；open = 未关闭总数）。
 *
 * @param {object} filters { projectId?, customerId? }
 * @returns {Promise<object>} { total, open, bySeverity: {critical,high,medium,low,info,unknown}, byStatus: {...} }
 */
export async function fetchFindingsSummary(filters = {}) {
  const params = {}
  if (filters.projectId) params.projectId = filters.projectId
  if (filters.customerId) params.customerId = filters.customerId
  return findingSearchRequest({ method: 'get', url: '/findings/summary', params })
}
