import React from 'react'
import { MemoryRouter } from 'react-router-dom'
import { render, screen, waitFor, fireEvent, act } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * 报告中心 · 综合报告入口的渲染与交互测试（plan.md 任务 8）。
 *
 * 盖三件事：
 * 1. “生成综合报告”入口真的出现在 DOM 里；
 * 2. 选择评估作业并提交后，调用 POST /projects/{id}/reports/composite 且刷新报告列表；
 * 3. 引擎拒绝（400，如缺章节根键）时页面给出可读错误，不白屏。
 *
 * 数据全部来自 mock，不依赖后端。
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

const ReportCenter = (await import('./ReportCenter')).default

const REPORTS = [
  { id: 9, name: '软件供应链安全风险评估报告-综合-8.docx', format: 'docx', createdAt: '2026-11-01T10:00:00Z' },
]

const ASSESSMENTS = [
  { assessmentId: 8, projectId: 50, name: 'OpenSCA 平台自评', status: 'DRAFT', itemTotal: 14 },
]

function renderPage() {
  return render(
    <MemoryRouter>
      <ReportCenter />
    </MemoryRouter>,
  )
}

beforeEach(() => {
  vi.clearAllMocks()
  api.fetchReports.mockResolvedValue(REPORTS)
  api.fetchCustomers.mockResolvedValue([])
  api.fetchProjects.mockResolvedValue([])
  api.fetchChecklistAssessments.mockResolvedValue(ASSESSMENTS)
  api.generateCompositeReport.mockResolvedValue({ reportId: 201, objectKey: 'composite-reports/1/8/x.docx', sizeBytes: 12345 })
})

/** 打开对话框并等待作业列表加载完成后再选中目标作业。 */
async function openAndPickAssessment() {
  fireEvent.click(await screen.findByText('生成综合报告'))
  await waitFor(() => expect(api.fetchChecklistAssessments).toHaveBeenCalled())
  await waitFor(() => {
    // MUI Select 需在数据就绪后 mouseDown 才会渲染选项到 portal
    // （页面新增了客户筛选下拉，故按 testid 定位评估作业下拉）
    expect(screen.getByTestId('composite-assessment-select')).toBeTruthy()
  })
  await act(async () => { fireEvent.mouseDown(screen.getByTestId('composite-assessment-select')) })
  fireEvent.click(await screen.findByText((content, el) =>
    el?.tagName === 'LI' && content.includes('OpenSCA 平台自评')))
}

describe('报告中心 · 综合报告入口', () => {
  it('渲染“生成综合报告”入口与既有报告列表', async () => {
    renderPage()
    expect(await screen.findByText('生成综合报告')).toBeTruthy()
    await waitFor(() => expect(screen.getByText('软件供应链安全风险评估报告-综合-8.docx')).toBeTruthy())
  })

  it('选择评估作业并提交 → 调用综合报告接口并刷新列表', async () => {
    renderPage()
    await openAndPickAssessment()

    fireEvent.click(screen.getByRole('button', { name: '开始生成' }))

    await waitFor(() => {
      expect(api.generateCompositeReport).toHaveBeenCalledWith(50, { assessmentId: 8 })
    })
    await waitFor(() => {
      // 成功后刷新报告列表（第二次 fetchReports）
      expect(api.fetchReports.mock.calls.length).toBeGreaterThanOrEqual(2)
    })
    expect(await screen.findByText(/已开始生成综合报告/)).toBeTruthy()
  })

  it('引擎 400 拒绝时展示可读错误，不白屏', async () => {
    api.generateCompositeReport.mockRejectedValue(
      Object.assign(new Error('综合报告渲染未通过：缺少根键: standards'), { status: 400 }))
    renderPage()
    await openAndPickAssessment()
    fireEvent.click(screen.getByRole('button', { name: '开始生成' }))

    expect(await screen.findByText(/综合报告渲染未通过/)).toBeTruthy()
    // 页面仍挂着（未白屏）：报告列表仍在
    expect(screen.getByText('报告名称')).toBeTruthy()
  })
})
