import React from 'react'
import { MemoryRouter } from 'react-router-dom'
import { render, screen, waitFor, fireEvent, act } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * 报告中心 · 客户维度筛选（plan.md R2）。
 *
 * 盖三件事：
 * 1. 列表带"客户"列，归属缺失时显示 `--`（三类报告混排时能看出归属）；
 * 2. 客户下拉选项来自 `GET /customers`；
 * 3. 选中客户后以 `{ customerId }` 重新拉列表，不传参数时行为不变（全部客户）。
 *
 * 数据全部来自 mock，不代表后端真实实现。
 */
const api = {
  fetchReports: vi.fn(),
  fetchCustomers: vi.fn(),
  fetchProjects: vi.fn(),
  getReportDownloadUrl: vi.fn((id) => `/api/reports/${id}/download`),
  downloadWithAuth: vi.fn(),
  fetchChecklistAssessments: vi.fn(),
  generateCompositeReport: vi.fn(),
  generateProjectReport: vi.fn(),
}

vi.mock('../api/client', () => api)

const ReportCenter = (await import('../pages/ReportCenter')).default

const CUSTOMERS = [
  { id: 5, name: '甲客户' },
  { id: 6, name: '乙客户' },
]

const REPORTS = [
  { id: 1, name: '技术检测报告-扫描1', format: 'docx', customerId: 5, customerName: '甲客户', createdAt: '2026-11-01T10:00:00Z' },
  { id: 2, name: '客户整体报告-乙', format: 'docx', customerId: 6, customerName: '乙客户', createdAt: '2026-11-02T10:00:00Z' },
  { id: 3, name: '历史报告-无归属', format: 'html', createdAt: '2026-10-30T10:00:00Z' },
]

function renderPage() {
  return render(
    <MemoryRouter>
      <ReportCenter />
    </MemoryRouter>,
  )
}

/** 打开客户下拉并选中指定客户。 */
async function pickCustomer(name) {
  await act(async () => { fireEvent.mouseDown(screen.getByTestId('report-customer-filter')) })
  fireEvent.click(await screen.findByRole('option', { name }))
}

beforeEach(() => {
  vi.clearAllMocks()
  api.fetchCustomers.mockResolvedValue(CUSTOMERS)
  api.fetchProjects.mockResolvedValue([])
  api.fetchReports.mockImplementation(async (filters = {}) => (
    filters.customerId
      ? REPORTS.filter((r) => String(r.customerId) === String(filters.customerId))
      : REPORTS
  ))
  api.fetchChecklistAssessments.mockResolvedValue([])
})

describe('报告中心 · 客户维度筛选', () => {
  it('默认不带客户参数，列表展示客户列（缺失显示 --）', async () => {
    renderPage()

    expect(await screen.findByText('技术检测报告-扫描1')).toBeTruthy()
    expect(screen.getByRole('columnheader', { name: '客户' })).toBeTruthy()
    // 下拉默认展示「全部客户」（空值经 displayEmpty 渲染，否则显示为空白）
    expect(screen.getByText('全部客户')).toBeTruthy()
    expect(screen.getByText('甲客户')).toBeTruthy()
    expect(screen.getByText('乙客户')).toBeTruthy()
    // 无归属报告（历史数据）降级显示 --
    expect(screen.getByText('--')).toBeTruthy()
    expect(api.fetchReports).toHaveBeenCalledWith({})
  })

  it('客户下拉选项来自客户接口', async () => {
    renderPage()
    await waitFor(() => expect(api.fetchCustomers).toHaveBeenCalled())

    await act(async () => { fireEvent.mouseDown(screen.getByTestId('report-customer-filter')) })
    expect(await screen.findByRole('option', { name: '全部客户' })).toBeTruthy()
    expect(await screen.findByRole('option', { name: '甲客户' })).toBeTruthy()
    expect(await screen.findByRole('option', { name: '乙客户' })).toBeTruthy()
  })

  it('选中客户后按 customerId 重新拉列表，只保留该客户报告', async () => {
    renderPage()
    await screen.findByText('技术检测报告-扫描1')

    await pickCustomer('甲客户')

    await waitFor(() => expect(api.fetchReports).toHaveBeenLastCalledWith({ customerId: '5' }))
    await waitFor(() => expect(screen.queryByText('客户整体报告-乙')).toBeNull())
    expect(screen.getByText('技术检测报告-扫描1')).toBeTruthy()
  })

  it('筛选结果为空时给出空态文案', async () => {
    renderPage()
    await screen.findByText('技术检测报告-扫描1')
    api.fetchReports.mockResolvedValue([])

    await pickCustomer('乙客户')

    expect(await screen.findByText('暂无报告')).toBeTruthy()
  })
})
