import React from 'react'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import RiskCenter, { BATCH_STATUS_OPTIONS, normalizeSeverity, findingCveId } from '../pages/RiskCenter'
import {
  fetchFindings, fetchFindingsPage, fetchFindingStats, bulkUpdateFindingStatus, getVexSummary,
  exportOpenVex, importOpenVex, getVexAppendixUrl, downloadWithAuth,
} from '../api/client'

vi.mock('../api/client', () => ({
  fetchFindings: vi.fn(),
  fetchFindingsPage: vi.fn(),
  fetchFindingStats: vi.fn(),
  bulkUpdateFindingStatus: vi.fn(),
  getVexSummary: vi.fn(),
  exportOpenVex: vi.fn(),
  importOpenVex: vi.fn(),
  getVexAppendixUrl: vi.fn(() => '/api/findings/vex/appendix'),
  downloadWithAuth: vi.fn(),
}))

// 风险中心的「批量处理」和「导出」原本都是死按钮。
// 批量处理契约：必须先勾选、逐条提交复核（服务端每条都会校验租户归属）、
// 成功后清空选择并刷新列表；不勾选时按钮不可用。
// 导出契约：把当前筛选结果导出成 CSV。

const FINDINGS = [
  { id: 11, title: 'log4j RCE', severity: '极危', component_name: 'log4j-core', project_name: 'spring-app', status: 'OPEN', created_at: '2026-09-01T10:00:00Z' },
  { id: 12, title: 'lodash 原型污染', severity: '高危', component_name: 'lodash', project_name: 'web-app', status: 'OPEN', created_at: '2026-09-02T10:00:00Z' },
]

function renderPage() {
  return render(
    <MemoryRouter>
      <RiskCenter />
    </MemoryRouter>,
  )
}

describe('风险中心 · 批量处理 / 导出', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    fetchFindings.mockResolvedValue(FINDINGS)
    // 列表已改为服务端分页（缺陷 D8）：页面用 fetchFindingsPage 取数，统计卡用 fetchFindingStats
    fetchFindingsPage.mockResolvedValue({ items: FINDINGS, total: FINDINGS.length })
    fetchFindingStats.mockResolvedValue({ total: 2, bySeverity: { critical: 1, high: 1, medium: 0, low: 0 } })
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
    await waitFor(() => expect(fetchFindingsPage).toHaveBeenCalledTimes(2))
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

  it('列表加载失败时展示可读错误', async () => {
    fetchFindingsPage.mockRejectedValue(new Error('风险数据加载失败'))

    renderPage()

    await waitFor(() => expect(screen.getByText('风险数据加载失败')).toBeTruthy())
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