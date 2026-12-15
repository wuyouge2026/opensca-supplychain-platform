import { describe, it, expect, vi, beforeEach } from 'vitest'
import request from '../sdk/request'
import { searchFindings, fetchFindingsSummary } from '../api/findingSearch'

// 风险中心切服务端分页后的两个新接口。这里锁定 query 组装与返回结构归一化：
// - 空过滤参数不进 query（避免把 keyword= 这样的空串发给后端）
// - 返回缺 items/total 时归一化成 {items: [], total: 0}，页面不用各自兜底
// - 服务端中文可读错误提到 err.message 并保留 status（与 score/portal 同口径）
vi.mock('../sdk/request', () => ({ default: vi.fn() }))

describe('api/findingSearch · searchFindings', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('GET /findings/search：传 page/pageSize 与非空过滤参数，空值跳过', async () => {
    request.mockResolvedValue({ data: { items: [], total: 0, page: 1, pageSize: 20 } })

    await searchFindings({
      page: 1,
      pageSize: 20,
      severity: 'critical',
      status: 'open',
      keyword: 'log4j',
      customerId: '3',
      projectId: 7,
      scanTaskId: undefined,
      assetId: '',
      status2: 'ignored-unknown-key',
    })

    expect(request).toHaveBeenCalledTimes(1)
    const config = request.mock.calls[0][0]
    expect(config.method).toBe('get')
    expect(config.url).toBe('/findings/search')
    expect(config.params).toEqual({
      page: 1,
      pageSize: 20,
      severity: 'critical',
      status: 'open',
      keyword: 'log4j',
      customerId: '3',
      projectId: 7,
    })
  })

  it('page/pageSize 未传时不进 query（由调用方决定默认分页）', async () => {
    request.mockResolvedValue({ data: { items: [], total: 0 } })

    await searchFindings({})

    expect(request.mock.calls[0][0].params).toEqual({})
  })

  it('返回结构归一化：items 缺失为空数组、total 缺失为 0', async () => {
    request.mockResolvedValue({ data: { items: [{ id: 1 }], total: 5 } })
    expect(await searchFindings({})).toEqual({ items: [{ id: 1 }], total: 5, page: undefined, pageSize: undefined })

    request.mockResolvedValue({ data: null })
    expect(await searchFindings({})).toEqual({ items: [], total: 0, page: undefined, pageSize: undefined })
  })

  it('失败时把服务端中文可读消息提到 err.message 并保留 status', async () => {
    request.mockRejectedValue({ response: { status: 403, data: { message: '仅管理员可访问该接口' } } })

    await expect(searchFindings({})).rejects.toMatchObject({
      message: '仅管理员可访问该接口',
      status: 403,
    })
  })
})

describe('api/findingSearch · fetchFindingsSummary', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('GET /findings/summary：只传 projectId/customerId，其余过滤参数不进 query', async () => {
    request.mockResolvedValue({ data: { total: 2, open: 1, bySeverity: {}, byStatus: {} } })

    const data = await fetchFindingsSummary({ projectId: 7, customerId: '3', severity: 'high' })

    expect(request).toHaveBeenCalledTimes(1)
    const config = request.mock.calls[0][0]
    expect(config.url).toBe('/findings/summary')
    expect(config.params).toEqual({ projectId: 7, customerId: '3' })
    expect(data).toEqual({ total: 2, open: 1, bySeverity: {}, byStatus: {} })
  })

  it('不带过滤参数时 params 为空对象', async () => {
    request.mockResolvedValue({ data: {} })

    await fetchFindingsSummary({})

    expect(request.mock.calls[0][0].params).toEqual({})
  })
})
