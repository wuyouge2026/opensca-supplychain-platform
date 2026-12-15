import React from 'react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { render, screen, waitFor, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * 扫描结果页 · 引擎覆盖（P1-4）。
 *
 * 背景：活动度/容器配置这类引擎「开启但缺数据源」时产出 0 条，与「跑了没风险」
 * 在界面上无法区分。扫描器现在在 summary.engine_coverage 里带 ran/error，
 * 本页必须把「已运行 · N 条」「未运行 + 原因」「未启用」明确分开显示。
 */

vi.mock('../api/client', () => ({
  fetchScanTask: vi.fn(),
  fetchReports: vi.fn(),
  fetchFindings: vi.fn(),
  fetchSbomByScanTask: vi.fn(),
  getReportDownloadUrl: vi.fn(),
  downloadWithAuth: vi.fn(),
}))

// jsdom 无 canvas：ECharts 用空壳替掉图表实例
vi.mock('echarts-for-react/lib/core', () => ({
  default: () => <div data-testid="echarts-stub" />,
}))

const api = await import('../api/client')
const ScanResult = (await import('../pages/ScanResult')).default

function renderPage() {
  return render(
    <MemoryRouter initialEntries={['/scans/7/result']}>
      <Routes>
        <Route path="/scans/:scanId/result" element={<ScanResult />} />
      </Routes>
    </MemoryRouter>,
  )
}

describe('扫描结果 · 引擎覆盖', () => {
  beforeEach(() => {
    api.fetchScanTask.mockResolvedValue({
      id: 7,
      status: 'COMPLETED',
      projectName: 'demo',
      summary: {
        overall_score: 70,
        overall_level: 'medium',
        total_components: 2,
        total_findings: 2,
        engine_coverage: [
          { stage: 'secret', ran: true, findings: 2, error: '' },
          {
            stage: 'activityCheck',
            ran: false,
            findings: 0,
            error: '未配置活动度数据源（缺少 activity-snapshot.json 或 GITHUB_TOKEN）',
          },
          { stage: 'containerCheck', ran: false, findings: 0, error: '未启用' },
        ],
      },
    })
    api.fetchReports.mockResolvedValue([])
    api.fetchFindings.mockResolvedValue([])
    api.fetchSbomByScanTask.mockResolvedValue([])
  })

  it('已运行阶段显示运行状态与发现数，未运行阶段显示原因，禁用阶段显示未启用', async () => {
    renderPage()

    await waitFor(() => expect(screen.getByText('引擎覆盖')).toBeTruthy())
    const coverage = within(screen.getByTestId('engine-coverage'))

    expect(coverage.getByText('密钥检测')).toBeTruthy()
    expect(coverage.getByText('已运行 · 2 条')).toBeTruthy()

    expect(coverage.getByText('维护活跃度评分')).toBeTruthy()
    expect(coverage.getByText('未运行')).toBeTruthy()
    expect(
      coverage.getByText('未配置活动度数据源（缺少 activity-snapshot.json 或 GITHUB_TOKEN）'),
    ).toBeTruthy()

    expect(coverage.getByText('容器配置检查')).toBeTruthy()
    expect(coverage.getByText('未启用')).toBeTruthy()
  })
})
