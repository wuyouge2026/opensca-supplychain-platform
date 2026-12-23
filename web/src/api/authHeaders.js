/**
 * 非 axios 直连 fetch 的认证头构造函数。
 *
 * <p>axios 请求在 sdk/request.ts 统一注入 Authorization 与 X-OpenSCA-Customer-Id；
 * 下载、报告预览和 Copilot SSE 使用原生 fetch，必须复用同一份会话头，
 * 否则服务端 AuthInterceptor 会按“未选择客户”拒绝普通 USER。
 */
export function getAuthHeaders(extra = {}) {
  const headers = { ...extra }
  if (typeof window === 'undefined') {
    return headers
  }
  const token = window.localStorage.getItem('token') || ''
  const customerId = window.localStorage.getItem('activeCustomerId') || ''
  if (token) {
    headers.Authorization = `Bearer ${token}`
  }
  if (customerId) {
    headers['X-OpenSCA-Customer-Id'] = customerId
  }
  return headers
}

/** 使用统一会话头发起 fetch，保留调用方传入的其他选项与业务头。 */
export function authFetch(url, options = {}) {
  return fetch(url, {
    ...options,
    headers: getAuthHeaders(options.headers || {}),
  })
}
