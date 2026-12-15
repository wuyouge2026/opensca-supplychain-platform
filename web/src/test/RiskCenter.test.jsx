import React from 'react'
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import RiskCenter, { BATCH_STATUS_OPTIONS, normalizeSeverity, findingCveId } from '../pages/RiskCenter';
import { bulkUpdateFindingStatus, getVexSummary, exportOpenVex, downloadWithAuth } from '../api/client';
import { searchFindings, fetchFindingsSummary } from '../api/findingSearch';

vi.mock('../api/client', () => ({
  getActiveCustomerId: () => '',
  setActiveCustomerId: vi.fn(),
  ACTIVE_CUSTOMER_EVENT: 'activecustomerchanged',
  ACTIVE_CUSTOMER_KEY: 'activeCustomerId',
  bulkUpdateFindingStatus: vi.fn(),
  getVexSummary: vi.fn(),
  exportOpenVex: vi.fn(),
  importOpenVex: vi.fn(),
  getVexAppendixUrl: vi.fn(() => '/api/findings/vex/appendix'),
  downloadWithAuth: vi.fn(),
}))

vi.mock('../api/findingSearch', () => ({
  searchFindings: vi.fn(),
  fetchFindingsSummary: vi.fn(),
}))

// 风险中心的「批量处理」「导出」契约不变；列表已切服务端分页：
// - 主列表走 GET /findings/search（page 从 1 开始，过滤参数进服务端，页码变化触发新请求）
// - 统计卡走 GET /findings/summary（不再前端现算；severity 桶只含未关闭条目）
// - 筛选变化必须回到第 1 页；空数据保留「暂无风险数据」空态

const FINDINGS = [
  { id: 11, title: 'log4j RCE', severity: '极危', component_name: 'log4j-core', project_name: 'spring-app', status: 'OPEN', created_at: '2026-09-01T10:00:00Z' },
  { id: 12, title: 'lodash 原型污染', severity: '高危', component_name: 'lodash', project_name: 'web-app', status: 'OPEN', created_at: '2026-09-02T10:00:00Z' },
]

const SUMMARY = {
  total: 12,
  open: 7,
  bySeverity: { critical: 3, high: 4, medium: 2, low: 1, info: 2, unknown: 0 },
  byStatus: {},
}

function mockSearchPage(items = FINDINGS, total = FINDINGS.length) {
  searchFindings.mockResolvedValue({ items, total, page: 1, pageSize: 20 })
}

function renderPage() {
  return render(
    <MemoryRouter>
      <RiskCenter />
    </MemoryRouter>,
  )
}

describe('风险中心 · 服务端分页列表', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    mockSearchPage()
    fetchFindingsSummary.mockResolvedValue(SUMMARY)
    getVexSummary.mockResolvedValue({ total: 2, exempted: 1, effective: 1, byStatus: { NOT_STARTED: 1, NOT_AFFECTED: 1 } })
    URL.createObjectURL = vi.fn(() => 'blob:mock')
    URL.revokeObjectURL = vi.fn()
  })

  it('首屏请求 /findings/search：page=1、pageSize=20，列表渲染当前页数据', async () => {
    renderPage()

    await waitFor(() => expect(screen.getByText('log4j-core')).toBeTruthy())
    expect(searchFindings).toHaveBeenCalledTimes(1)
    expect(searchFindings.mock.calls[0][0]).toMatchObject({ page: 1, pageSize: 20 })
  })

  it('点下一页触发 page=2 的新请求', async () => {
    // 总数超过一页（20 条）时下一页按钮才可用
    mockSearchPage(FINDINGS, 45)
    renderPage()
    await waitFor(() => expect(screen.getByText('log4j-core')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('下一页'))

    await waitFor(() => expect(searchFindings).toHaveBeenCalledTimes(2))
    expect(searchFindings.mock.calls[1][0]).toMatchObject({ page: 2, pageSize: 20 })
  })

  it('筛选变化回到第 1 页并把过滤参数交给服务端（severity 转英文码）', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByText('log4j-core')).toBeTruthy())

    fireEvent.mouseDown(screen.getByLabelText('严重程度'))
    fireEvent.click(screen.getByRole('option', { name: '极危' }))

    await waitFor(() => expect(searchFindings).toHaveBeenCalledTimes(2))
    const filters = searchFindings.mock.calls[1][0]
    expect(filters.page).toBe(1)
    expect(filters.severity).toBe('critical')
  })

  it('统计卡来自 /findings/summary：四个严重度桶 + 信息桶 + 未关闭', async () => {
    renderPage()

    await waitFor(() => expect(fetchFindingsSummary).toHaveBeenCalledTimes(1))
    await waitFor(() => expect(screen.getByTestId('stat-critical').textContent).toBe('3'))
    expect(screen.getByTestId('stat-high').textContent).toBe('4')
    expect(screen.getByTestId('stat-medium').textContent).toBe('2')
    expect(screen.getByTestId('stat-low').textContent).toBe('1')
    expect(screen.getByTestId('stat-info').textContent).toBe('2')
    expect(screen.getByTestId('stat-open').textContent).toBe('7')
  })

  it('summary 未返回时统计卡显示 -- 而不是伪装成 0', async () => {
    fetchFindingsSummary.mockRejectedValue(new Error('统计暂不可用'))

    renderPage()

    await waitFor(() => expect(screen.getByTestId('stat-critical').textContent).toBe('--'))
    await waitFor(() => expect(screen.getByText('log4j-core')).toBeTruthy())
  })

  it('空数据保留「暂无风险数据」空态', async () => {
    mockSearchPage([], 0)
    renderPage()

    await waitFor(() => expect(screen.getByText('暂无风险数据')).toBeTruthy())
  })

  it('列表加载失败时展示可读错误', async () => {
    searchFindings.mockRejectedValue(new Error('风险数据加载失败'))

    renderPage()

    await waitFor(() => expect(screen.getByText('风险数据加载失败')).toBeTruthy())
  })
})

describe('风险中心 · 批量处理 / 导出', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    mockSearchPage()
    fetchFindingsSummary.mockResolvedValue(SUMMARY)
    getVexSummary.mockResolvedValue({ total: 2, exempted: 1, effective: 1, byStatus: { NOT_STARTED: 1, NOT_AFFECTED: 1 } })
    URL.createObjectURL = vi.fn(() => 'blob:mock')
    URL.revokeObjectURL = vi.fn()
  })

  it('未勾选任何风险时，批量处理按钮不可用', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByText('log4j-core')).toBeTruthy())

    expect(screen.getByLabelText('risk-batch-open')).toBeDisabled()
  })

  it('勾选后批量处理提交：按所选状态逐条提交并刷新列表', async () => {
    bulkUpdateFindingStatus.mockResolvedValue(undefined)
    renderPage()
    await waitFor(() => expect(screen.getByText('log4j-core')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('risk-select-11'))
    expect(screen.getByLabelText('risk-batch-open')).not.toBeDisabled()

    fireEvent.click(screen.getByLabelText('risk-batch-open'))
    await waitFor(() => expect(screen.getByRole('dialog')).toBeTruthy())
    fireEvent.change(screen.getByLabelText('备注（可选）'), { target: { value: '  已核对  ' } })
    fireEvent.click(screen.getByLabelText('risk-batch-submit'))

    await waitFor(() => expect(bulkUpdateFindingStatus).toHaveBeenCalledTimes(1))
    expect(bulkUpdateFindingStatus.mock.calls[0]).toEqual([[11], 'CONFIRMED', '已核对'])
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    await waitFor(() => expect(searchFindings).toHaveBeenCalledTimes(2))
    expect(screen.getByText(/已处理 1 条风险/)).toBeTruthy()
  })

  it('全选后批量处理覆盖当前列表全部风险', async () => {
    bulkUpdateFindingStatus.mockResolvedValue(undefined)
    renderPage()
    await waitFor(() => expect(screen.getByText('log4j-core')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('risk-select-all'))
    fireEvent.click(screen.getByLabelText('risk-batch-open'))
    await waitFor(() => expect(screen.getByRole('dialog')).toBeTruthy())
    fireEvent.click(screen.getByLabelText('risk-batch-submit'))

    await waitFor(() => expect(bulkUpdateFindingStatus).toHaveBeenCalledTimes(1))
    expect(bulkUpdateFindingStatus.mock.calls[0][0]).toEqual([11, 12])
  })

  it('批量处理失败时展示可读错误且保留弹窗与选择', async () => {
    bulkUpdateFindingStatus.mockRejectedValue(new Error('风险不存在: 11'))
    renderPage()
    await waitFor(() => expect(screen.getByText('log4j-core')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('risk-select-11'))
    fireEvent.click(screen.getByLabelText('risk-batch-open'))
    await waitFor(() => expect(screen.getByRole('dialog')).toBeTruthy())
    fireEvent.click(screen.getByLabelText('risk-batch-submit'))

    await waitFor(() => expect(screen.getByText('风险不存在: 11')).toBeTruthy())
    expect(screen.getByRole('dialog')).toBeTruthy()
  })

  it('漏洞编号优先取 rawJson.rule_id，取不到再退回数字 id（避免整列都是 --）', () => {
    expect(findingCveId({ id: 5, rawJson: { rule_id: 'CVE-2021-44228' } })).toBe('CVE-2021-44228')
    expect(findingCveId({ id: 5 })).toBe('#5')
    expect(findingCveId(null)).toBe('--')
  })

  it('严重程度英文值统一成中文标签（否则统计卡会全是 0）', () => {
    expect(normalizeSeverity('high')).toBe('高危')
    expect(normalizeSeverity('LOW')).toBe('低危')
    expect(normalizeSeverity('critical')).toBe('极危')
    expect(normalizeSeverity('')).toBe('低危')
    // 未识别的值原样返回，不吞掉信息
    expect(normalizeSeverity('unknown')).toBe('unknown')
  })

  it('批量处理下拉只提供后端真正会改状态的目标值', () => {
    expect(BATCH_STATUS_OPTIONS.map((o) => o.value)).toEqual(['CONFIRMED', 'FALSE_POSITIVE', 'WONT_FIX'])
  })

  it('点击"导出"会生成 CSV', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByText('log4j-core')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('risk-export'))

    expect(URL.createObjectURL).toHaveBeenCalledTimes(1)
  })

  it('页头按双口径展示 VEX：含豁免与不含豁免必须同时给出', async () => {
    renderPage()

    await waitFor(() => expect(screen.getByLabelText('vex-summary')).toBeTruthy())
    const text = screen.getByLabelText('vex-summary').textContent
    // 只给降噪后的数字等于藏风险：两套数字必须都在
    expect(text).toContain('有效风险 1 条')
    expect(text).toContain('已声明不受影响 1 条')
  })

  it('导出 OpenVEX 与生成附录：各自触发下载并如实回显结果', async () => {
    exportOpenVex.mockResolvedValue({ statements: [{}, {}] })
    downloadWithAuth.mockResolvedValue(undefined)
    renderPage()
    await waitFor(() => expect(screen.getByLabelText('vex-export')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('vex-export'))
    await waitFor(() =>
      expect(screen.getByLabelText('vex-notice').textContent).toContain('已导出 VEX 声明 2 条'),
    )

    fireEvent.click(screen.getByLabelText('vex-appendix'))
    await waitFor(() => expect(downloadWithAuth).toHaveBeenCalledTimes(1))
    // 下载地址走同一接口，令牌由 downloadWithAuth 放进 Authorization 头
    expect(downloadWithAuth.mock.calls[0][0]).toBe('/api/findings/vex/appendix')
  })
})

