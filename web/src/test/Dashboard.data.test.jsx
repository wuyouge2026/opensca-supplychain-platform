import React from 'react'
import { MemoryRouter } from 'react-router-dom'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { describe, expect, it, vi, beforeEach } from 'vitest'

/**
 * 仪表板数据大盘（2026-11-04 合并方案 A）：
 * - KPI/风险分布/趋势/Top 风险项目全部来自后端聚合接口 /enterprise/dashboard（真实口径）；
 * - 页面不再包含硬编码演示图表；/enterprise 路由重定向到 /（导航单入口）；
 * - 导出 CSV 功能自原企业仪表盘迁入。
 */

const { apiGet } = vi.hoisted(() => ({ apiGet: vi.fn() }))

vi.mock('../api/client', () => ({
  api: { get: apiGet },
  checkBackendStatus: vi.fn().mockResolvedValue({ online: true }),
  // 客户上下文导出（useActiveCustomer hook 依赖）
  getActiveCustomerId: () => '',
  setActiveCustomerId: vi.fn(),
  ACTIVE_CUSTOMER_EVENT: 'activecustomerchanged',
  ACTIVE_CUSTOMER_KEY: 'activeCustomerId',
}))
// jsdom 无 canvas：ECharts 用空壳替掉图表实例（同时避开 zrender dispose 异常）
vi.mock('echarts-for-react/lib/core', () => ({
  default: ({ option }) => (
    <div data-testid="echarts-stub" data-series={JSON.stringify(option?.series || [])} />
  ),
}))

const Dashboard = (await import('../pages/Dashboard')).default

const MOCK_DASHBOARD = {
  kpi: {
    total_projects: 21,
    total_scans: 68,
    total_assets: 3456,
    total_findings: 210,
    overall_avg_score: 60.6,
    compliance_rate: 92,
  },
  // 与 Spring EnterpriseController 实际返回结构一致：severity 为 rows 数组，
  // top_risk_projects 仅含 finding_count/critical_count（无评分字段）
  severity_distribution: [
    { name: 'CRITICAL', value: 50 },
    { name: 'high', value: 120 },
    { name: '中危', value: 30 },
  ],
  trend: [
    { date: '2026-11-01', scans: 5, findings: 0 },
    { date: '2026-11-02', scans: 8, findings: 0 },
  ],
  top_risk_projects: [
    { id: 1, name: 'payment-service', finding_count: 40, critical_count: 9 },
    { id: 2, name: 'go-micro', finding_count: 21, critical_count: 0 },
  ],
}

function renderDash() {
  return render(
    <MemoryRouter initialEntries={['/']}>
      <Dashboard />
    </MemoryRouter>,
  )
}

beforeEach(() => {
  vi.clearAllMocks()
  apiGet.mockImplementation((url) => {
    if (url === '/enterprise/dashboard') return Promise.resolve(MOCK_DASHBOARD)
    if (url === '/enterprise/dashboard/export') return Promise.resolve({ csv: 'a,b\n1,2', filename: 'd.csv' })
    return Promise.reject(new Error(`unexpected url: ${url}`))
  })
})

describe('仪表板 · 数据大盘合并（方案 A）', () => {
  it('KPI 渲染后端聚合真实值（不再使用前端拼接/演示数据）', async () => {
    renderDash()
    await waitFor(() => expect(screen.getByText('21')).toBeTruthy())
    expect(screen.getByText('68')).toBeTruthy()
    expect(screen.getByText('3456')).toBeTruthy()
    expect(screen.getByText('210')).toBeTruthy()
    expect(screen.getByText('60.6/100')).toBeTruthy()
    expect(screen.getByText('92%')).toBeTruthy()
  })

  it('单一标题「仪表板」：不再出现「企业仪表盘」重复入口', async () => {
    renderDash()
    await waitFor(() => expect(screen.getByText('风险分布')).toBeTruthy())
    expect(screen.getByText('仪表板')).toBeTruthy()
    expect(screen.queryByText('企业仪表盘')).toBeNull()
  })

  it('真实区块渲染：Top 风险项目展示真实发现/严重计数（不虚构评分）', async () => {
    renderDash()
    await waitFor(() => expect(screen.getByText('payment-service')).toBeTruthy())
    expect(screen.getByText('go-micro')).toBeTruthy()
    expect(screen.getByText('40 项发现')).toBeTruthy()
    expect(screen.getByText('严重 9')).toBeTruthy()
    expect(screen.getByText('21 项发现')).toBeTruthy()
    expect(screen.getByText('一般')).toBeTruthy()
  })

  it('severity rows 数组归一化：大小写/中文等级合并后进入饼图 series', async () => {
    renderDash()
    await waitFor(() => expect(screen.getByText('风险分布')).toBeTruthy())
    const stub = screen.getAllByTestId('echarts-stub').at(0)
    const series = JSON.parse(stub.dataset.series)
    const pieData = series[0].data
    expect(pieData.find(d => d.name === '严重').value).toBe(50)
    expect(pieData.find(d => d.name === '高危').value).toBe(120)
    expect(pieData.find(d => d.name === '中危').value).toBe(30)
  })

  it('导出 CSV：调用导出接口并触发浏览器下载', async () => {
    const urlSpy = vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:x')
    const revokeSpy = vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => {})
    renderDash()
    fireEvent.click(await screen.findByRole('button', { name: /导出 CSV/ }))
    await waitFor(() => expect(apiGet).toHaveBeenCalledWith('/enterprise/dashboard/export'))
    expect(urlSpy).toHaveBeenCalled()
    expect(revokeSpy).toHaveBeenCalled()
    urlSpy.mockRestore()
    revokeSpy.mockRestore()
  })

  it('接口失败：展示可读错误 Alert，工作台条仍可用', async () => {
    apiGet.mockRejectedValue(new Error('服务暂不可用'))
    renderDash()
    expect(await screen.findByText(/数据加载失败: 服务暂不可用/)).toBeTruthy()
    // 快捷入口卡不受大盘错误影响
    expect(screen.getByText('发起扫描')).toBeTruthy()
  })
})
