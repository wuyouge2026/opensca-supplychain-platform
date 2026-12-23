import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { downloadWithAuth } from '../api/client'

/**
 * 非 axios 的直连 fetch 也必须携带服务端会话客户上下文，
 * 否则 AuthInterceptor 会在普通 USER 已选客户后返回 403。
 */
describe('downloadWithAuth 客户上下文头', () => {
  beforeEach(() => {
    window.localStorage.setItem('token', 'tok-download')
    window.localStorage.setItem('activeCustomerId', '7')
    vi.spyOn(globalThis, 'fetch').mockResolvedValue({
      ok: true,
      status: 200,
      headers: new Headers(),
      blob: async () => new Blob(['x']),
    })
    URL.createObjectURL = vi.fn(() => 'blob:download')
    URL.revokeObjectURL = vi.fn()
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
  })

  afterEach(() => {
    vi.restoreAllMocks()
    vi.unstubAllGlobals()
    window.localStorage.removeItem('token')
    window.localStorage.removeItem('activeCustomerId')
  })

  it('携带 Authorization 与 X-OpenSCA-Customer-Id', async () => {
    await downloadWithAuth('/api/reports/12/download', 'report.html')

    expect(globalThis.fetch).toHaveBeenCalledTimes(1)
    const [url, init] = globalThis.fetch.mock.calls[0]
    expect(url).toBe('/api/reports/12/download')
    expect(init.headers.Authorization).toBe('Bearer tok-download')
    expect(init.headers['X-OpenSCA-Customer-Id']).toBe('7')
  })
})
