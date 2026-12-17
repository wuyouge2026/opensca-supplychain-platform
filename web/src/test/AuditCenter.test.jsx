import React from 'react'
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import AuditCenter from '../pages/AuditCenter'
import { searchAuditLogs, fetchAuditActions } from '../api/client'

/**
 * 审计中心（2026-12-17 P1 重建）行为锁定——这个页面此前是四个平台管理模块里
 * 唯一没有测试的（过滤器与真实动作名错位、无分页、detail 不可见都因此漏过）。
 *
 * 只 mock api/client 的两个取数函数：页面 → HTTP 参数拼装 → 渲染的整条链路是真代码，
 * 断言的 query 是真正会发出去的那一个。
 *
 * 钉死的口径：
 * 1. 服务端分页——page/pageSize 必须随 TablePagination 交互变化（旧版永远只有最近 100 条）；
 * 2. 动作字典来自 /audit/actions 的真实动作名（旧版写死 LOGIN/SCAN 这类空选项）；
 * 3. 详情弹窗展示 pretty-print 的 detail（审计可追责的核心载荷），且对 HTML 内容转义；
 * 4. 导出走同一过滤条件、pageSize=500 上限，命中超限时必须明确告警被截断。
 */

vi.mock('../api/client', () => ({
  searchAuditLogs: vi.fn(),
  fetchAuditActions: vi.fn(),
}))

const SEARCH_RESPONSE = {
  items: [
    {
      id: 1757,
      actor: 'admin',
      action: 'AUTH_LOGIN_SUCCESS',
      targetType: 'sys_user',
      targetId: '1',
      detail: { username: 'admin', userId: 1 },
      createdAt: '2026-12-17T06:00:00Z',
    },
    {
      id: 1756,
      actor: 'alice',
      action: 'SCAN_CREATED',
      targetType: 'scan_task',
      targetId: '38',
      detail: {
        projectId: 50,
        note: '<script>alert("xss")</script>',
        formats: ['HTML', 'JSON'],
      },
      createdAt: '2026-12-17T05:59:00Z',
    },
    {
      id: 1755,
      actor: 'system',
      action: 'CHECKLIST_AUTOFILL_RUN',
      targetType: 'checklist_assessment',
      targetId: '7',
      detail: null,
      createdAt: '2026-12-17T05:58:00Z',
    },
  ],
  total: 1757,
  page: 0,
  pageSize: 20,
}

const ACTIONS = [
  { action: 'AUTH_LOGIN_SUCCESS', count: 69 },
  { action: 'SCAN_CREATED', count: 10 },
  { action: 'REVIEW_FINDING', count: 42 },
  { action: 'CHECKLIST_AUTOFILL_RUN', count: 3 },
]

beforeEach(() => {
  vi.clearAllMocks()
  searchAuditLogs.mockResolvedValue(SEARCH_RESPONSE)
  fetchAuditActions.mockResolvedValue(ACTIONS)
})

afterEach(() => {
  cleanup()
})

describe('审计中心 · 服务端参数', () => {
  it('加载时发送 page/pageSize 到服务端（不再只取默认 100 条）', async () => {
    render(<AuditCenter />)

    await waitFor(() => expect(searchAuditLogs).toHaveBeenCalledTimes(1))
    expect(searchAuditLogs.mock.calls[0][0]).toMatchObject({ page: 0, pageSize: 20 })
    // 动作字典并行加载
    await waitFor(() => expect(fetchAuditActions).toHaveBeenCalledTimes(1))
  })

  it('点查询把过滤器发到服务端并回到第一页', async () => {
    render(<AuditCenter />)
    await waitFor(() => expect(screen.getByLabelText('audit-action-select')).toBeTruthy())

    fireEvent.mouseDown(screen.getByLabelText('audit-action-select'))
    fireEvent.click(await screen.findByRole('option', { name: /SCAN_CREATED/ }))
    fireEvent.change(screen.getByLabelText('详情检索'), { target: { value: '通道密钥' } })
    fireEvent.click(screen.getByLabelText('audit-apply-filters'))

    await waitFor(() => expect(searchAuditLogs).toHaveBeenCalledTimes(2))
    const payload = searchAuditLogs.mock.calls[1][0]
    expect(payload).toMatchObject({
      action: 'SCAN_CREATED',
      q: '通道密钥',
      page: 0,
      pageSize: 20,
    })
  })

  it('翻页后以新 page 重新请求服务端', async () => {
    render(<AuditCenter />)
    await waitFor(() => expect(screen.getByText('1-20 / 1757')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('Go to next page'))

    await waitFor(() => expect(searchAuditLogs).toHaveBeenCalledTimes(2))
    expect(searchAuditLogs.mock.calls[1][0]).toMatchObject({ page: 1, pageSize: 20 })
  })
})

describe('审计中心 · 动作字典来自真实动作名', () => {
  it('下拉选项是 /audit/actions 返回的真实动作名与条数，不再写死 LOGIN/SCAN', async () => {
    render(<AuditCenter />)
    await waitFor(() => expect(screen.getByLabelText('audit-action-select')).toBeTruthy())

    fireEvent.mouseDown(screen.getByLabelText('audit-action-select'))

    // 真实动作名出现在选项里（带条数）
    expect(await screen.findByRole('option', { name: /AUTH_LOGIN_SUCCESS（69）/ })).toBeTruthy()
    expect(screen.getByRole('option', { name: /REVIEW_FINDING（42）/ })).toBeTruthy()
    // 旧版错位的想象动作名永远不该出现
    expect(screen.queryByRole('option', { name: /^登录$/ })).toBeNull()
    expect(screen.queryByRole('option', { name: /^SCAN$/ })).toBeNull()
    expect(screen.queryByRole('option', { name: /^REVIEW$/ })).toBeNull()
  })

  it('动作字典加载失败不拖垮页面：下拉退化为只有「全部」', async () => {
    fetchAuditActions.mockRejectedValue(new Error('boom'))
    render(<AuditCenter />)

    await waitFor(() => expect(screen.getByText('AUTH_LOGIN_SUCCESS')).toBeTruthy())
    fireEvent.mouseDown(screen.getByLabelText('audit-action-select'))
    expect(screen.getByRole('option', { name: '全部' })).toBeTruthy()
  })
})

describe('审计中心 · 详情弹窗', () => {
  it('点「查看」渲染 pretty-print 的 detail_json', async () => {
    render(<AuditCenter />)
    await waitFor(() => expect(screen.getAllByText('查看').length).toBeGreaterThan(0))

    fireEvent.click(screen.getAllByText('查看')[0])

    const pre = await screen.findByTestId('audit-detail-json')
    expect(pre.textContent).toContain('"username": "admin"')
    expect(pre.textContent).toContain('"userId": 1')
    expect(screen.getByText(/审计详情 · #1757 · AUTH_LOGIN_SUCCESS/)).toBeTruthy()
  })

  it('detail 里的 HTML 按文本渲染（转义，不执行）', async () => {
    render(<AuditCenter />)
    await waitFor(() => expect(screen.getAllByText('查看').length).toBeGreaterThan(0))

    // 第二行（SCAN_CREATED）的 detail 带 <script>
    fireEvent.click(screen.getAllByText('查看')[1])

    const pre = await screen.findByTestId('audit-detail-json')
    // JSON.stringify 会转义字符串内的双引号（\"），但标签内容仍逐字在文本里
    expect(pre.textContent).toContain('<script>')
    expect(pre.textContent).toContain('alert(')
    expect(pre.textContent).toContain('</script>')
    // 关键：script 标签没有变成 DOM 元素（React 文本插值天然转义）
    expect(pre.querySelector('script')).toBeNull()
  })

  it('detail 为空的行没有「查看」按钮，显示占位', async () => {
    render(<AuditCenter />)
    await waitFor(() => expect(screen.getByText('CHECKLIST_AUTOFILL_RUN')).toBeTruthy())

    // 第三行 detail=null：不应出现第三个「查看」
    expect(screen.getAllByText('查看')).toHaveLength(2)
    expect(screen.getAllByText('--').length).toBeGreaterThan(0)
  })
})

describe('审计中心 · 导出', () => {
  it('导出按当前过滤器取数且 pageSize 钳到 500 上限', async () => {
    render(<AuditCenter />)
    await waitFor(() => expect(screen.getByText('1-20 / 1757')).toBeTruthy())

    fireEvent.mouseDown(screen.getByLabelText('audit-action-select'))
    fireEvent.click(await screen.findByRole('option', { name: /AUTH_LOGIN_SUCCESS/ }))
    fireEvent.click(screen.getByLabelText('audit-apply-filters'))
    await waitFor(() => expect(searchAuditLogs).toHaveBeenCalledTimes(2))

    URL.createObjectURL = vi.fn(() => 'blob:mock')
    URL.revokeObjectURL = vi.fn()
    fireEvent.click(screen.getByLabelText('audit-export'))

    await waitFor(() => expect(searchAuditLogs).toHaveBeenCalledTimes(3))
    const payload = searchAuditLogs.mock.calls[2][0]
    expect(payload).toMatchObject({
      action: 'AUTH_LOGIN_SUCCESS',
      page: 0,
      pageSize: 500,
    })
  })

  it('命中超过 500 条时明确告警导出被截断，不冒充全量', async () => {
    searchAuditLogs.mockImplementation((filters) => {
      if (filters?.pageSize === 500) {
        return Promise.resolve({ items: Array.from({ length: 500 }, (_, i) => ({
          id: i + 1, actor: 'a', action: 'X', targetType: 't', targetId: '', detail: {}, createdAt: '',
        })), total: 1757, page: 0, pageSize: 500 })
      }
      return Promise.resolve({ ...SEARCH_RESPONSE, total: 1757 })
    })
    URL.createObjectURL = vi.fn(() => 'blob:mock')
    URL.revokeObjectURL = vi.fn()

    render(<AuditCenter />)
    await waitFor(() => expect(screen.getByText('1-20 / 1757')).toBeTruthy())
    fireEvent.click(screen.getByLabelText('audit-export'))

    const notice = await screen.findByTestId('audit-notice')
    expect(notice.textContent).toContain('1757')
    expect(notice.textContent).toContain('500')
  })

  it('导出失败如实回显错误', async () => {
    searchAuditLogs.mockImplementation((filters) => {
      if (filters?.pageSize === 500) return Promise.reject(new Error('导出超时'))
      return Promise.resolve(SEARCH_RESPONSE)
    })
    render(<AuditCenter />)
    await waitFor(() => expect(screen.getByText('1-20 / 1757')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('audit-export'))

    expect(await screen.findByText('导出超时')).toBeTruthy()
  })
})

describe('审计中心 · 基础渲染', () => {
  it('空结果展示「暂无审计日志」，导出禁用', async () => {
    searchAuditLogs.mockResolvedValue({ items: [], total: 0, page: 0, pageSize: 20 })
    render(<AuditCenter />)

    expect(await screen.findByText('暂无审计日志')).toBeTruthy()
    expect(screen.getByLabelText('audit-export')).toBeDisabled()
  })

  it('加载失败展示错误', async () => {
    searchAuditLogs.mockRejectedValue(new Error('网络错误'))
    render(<AuditCenter />)

    expect(await screen.findByText('网络错误')).toBeTruthy()
  })
})
