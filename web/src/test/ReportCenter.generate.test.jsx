import React from 'react'
import { MemoryRouter } from 'react-router-dom'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * 报告中心 · 生成报告向导（2026-12-15 真接口化）。
 *
 * 覆盖四件事：
 * 1. 第 0 步项目选项来自真实 /projects 列表（不再硬编码 5 个假项目名），向导为 2 步；
 * 2. 选择项目与格式后调用 POST /projects/{id}/reports，参数为项目 id 与小写格式数组；
 * 3. 后端返回部分失败（failures）时页面显式提示哪些格式未生成及原因；
 * 4. 接口报错时展示可读消息、对话框不关闭、不刷新“成功”列表。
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

const PROJECTS = [
  { id: 30, name: '真实项目甲' },
  { id: 31, name: '真实项目乙' },
]

const REPORTS = [
  { id: 9, name: '历史报告.docx', format: 'docx', createdAt: '2026-11-01T10:00:00Z' },
]

function renderPage() {
  return render(
    <MemoryRouter>
      <ReportCenter />
    </MemoryRouter>,
  )
}

/** 打开生成向导，选择第 0 步项目并进入第 1 步格式选择。 */
async function openWizardAndPickProject(projectName = '真实项目甲') {
  fireEvent.click(await screen.findByRole('button', { name: '生成报告' }))
  const radio = await screen.findByRole('radio', { name: projectName })
  fireEvent.click(radio)
  fireEvent.click(screen.getByRole('button', { name: '下一步' }))
}

function pickFormats(...names) {
  for (const name of names) {
    fireEvent.click(screen.getByRole('checkbox', { name }))
  }
}

beforeEach(() => {
  vi.clearAllMocks()
  api.fetchReports.mockResolvedValue(REPORTS)
  api.fetchCustomers.mockResolvedValue([])
  api.fetchProjects.mockResolvedValue(PROJECTS)
  api.fetchChecklistAssessments.mockResolvedValue([])
  api.generateProjectReport.mockResolvedValue({
    projectId: 30,
    scanTaskId: 107,
    reports: [{ id: 601, name: '真实项目甲 安全报告.html', format: 'html' }],
    failures: [],
  })
})

describe('报告中心 · 生成报告向导', () => {
  it('项目选项来自真实项目接口，硬编码假项目名已移除，向导只有 2 步', async () => {
    renderPage()
    await openWizardAndPickProject()

    // 第 1 步：格式选择（不再有第 3 步 includeSbom/includeSast/includeAi）
    expect(screen.getByRole('checkbox', { name: 'HTML' })).toBeTruthy()
    expect(screen.getByRole('checkbox', { name: 'JSON' })).toBeTruthy()
    expect(screen.getByRole('checkbox', { name: 'PDF' })).toBeTruthy()
    expect(screen.queryByText('包含 SBOM')).toBeNull()
    expect(screen.queryByText('包含 SAST 分析')).toBeNull()
    expect(screen.queryByText('包含 AI 分析')).toBeNull()

    // 假项目名一个都不应出现（包括向导第 0 步之外的所有位置）
    for (const fake of [
      'spring-boot-app',
      'react-frontend',
      'node-api-service',
      'python-ml-pipeline',
      'go-micro-service',
    ]) {
      expect(screen.queryByText(fake)).toBeNull()
    }
  })

  it('提交后以所选项目 id 与格式数组调用生成接口，成功后刷新列表并关闭对话框', async () => {
    renderPage()
    await openWizardAndPickProject('真实项目乙')
    pickFormats('HTML', 'JSON')

    fireEvent.click(screen.getByRole('button', { name: '生成' }))

    await waitFor(() => {
      expect(api.generateProjectReport).toHaveBeenCalledWith('31', { formats: ['html', 'json'] })
    })
    await waitFor(() => {
      expect(api.fetchReports.mock.calls.length).toBeGreaterThanOrEqual(2)
    })
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull()
    })
  })

  it('后端返回 failures 时显式展示未生成的格式与原因，不静默宣称成功', async () => {
    api.generateProjectReport.mockResolvedValue({
      projectId: 30,
      scanTaskId: 107,
      reports: [{ id: 601, name: '真实项目甲 安全报告.html', format: 'html' }],
      failures: [{ format: 'pdf', reason: '当前环境未安装 Playwright，无法生成 PDF' }],
    })
    renderPage()
    await openWizardAndPickProject()
    pickFormats('HTML', 'PDF')

    fireEvent.click(screen.getByRole('button', { name: '生成' }))

    const notice = await screen.findByText(/以下格式未生成/)
    expect(notice.textContent).toContain('PDF')
    expect(notice.textContent).toContain('当前环境未安装 Playwright，无法生成 PDF')
  })

  it('接口报错时展示可读错误，对话框保持打开且不再刷新列表伪装成功', async () => {
    api.generateProjectReport.mockRejectedValue(
      new Error('该项目还没有已完成的扫描，无法生成报告'),
    )
    renderPage()
    await openWizardAndPickProject()
    pickFormats('HTML')

    fireEvent.click(screen.getByRole('button', { name: '生成' }))

    expect(await screen.findByText('该项目还没有已完成的扫描，无法生成报告')).toBeTruthy()
    expect(screen.getByRole('dialog')).toBeTruthy()
    // 初始加载只调用一次 fetchReports；失败后不应再刷新
    expect(api.fetchReports).toHaveBeenCalledTimes(1)
    // 没有“已开始生成”等成功文案
    expect(screen.queryByText(/已开始生成/)).toBeNull()
  })
})
