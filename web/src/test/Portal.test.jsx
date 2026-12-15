import React from 'react'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import Portal from '../pages/Portal'
import { PAGE_ROUTES } from '../routes/registry'

const portalApi = vi.hoisted(() => ({
  fetchPortalOverview: vi.fn(),
  fetchPortalProjects: vi.fn(),
  fetchPortalProjectFindings: vi.fn(),
  fetchPortalReports: vi.fn(),
  downloadPortalReport: vi.fn(),
  getPortalReportDownloadUrl: vi.fn(),
}))

vi.mock('../api/portal', () => portalApi)

const OVERVIEW = {
  customerId: 5,
  customerName: '甲方科技有限公司',
  projectCount: 2,
  openFindings: { total: 7, critical: 1, high: 2, medium: 3, low: 1 },
  reportCount: 3,
}

const PROJECTS = [
  {
    id: 11,
    name: '核心业务系统',
    code: 'P-1',
    status: 'ACTIVE',
    openFindings: 4,
    lastScanAt: '2026-12-01T08:00:00Z',
  },
]

const REPORTS = [
  {
    id: 21,
    name: '标准评估报告.html',
    format: 'html',
    createdAt: '2026-12-02T08:00:00Z',
  },
]

function mockHappyPath() {
  portalApi.fetchPortalOverview.mockResolvedValue(OVERVIEW)
  portalApi.fetchPortalProjects.mockResolvedValue(PROJECTS)
  portalApi.fetchPortalReports.mockResolvedValue(REPORTS)
  portalApi.fetchPortalProjectFindings.mockResolvedValue([
    {
      id: 101,
      title: 'Log4j 远程代码执行漏洞',
      severity: 'critical',
      status: 'OPEN',
      componentName: 'log4j-core',
      componentVersion: '2.14.1',
    },
  ])
  portalApi.downloadPortalReport.mockResolvedValue(undefined)
}

beforeEach(() => {
  window.localStorage.clear()
  vi.clearAllMocks()
  mockHappyPath()
})

afterEach(() => {
  cleanup()
  window.localStorage.clear()
})

describe('客户门户页（只读）', () => {
  it('渲染客户名、汇总卡片、项目与报告列表', async () => {
    render(<Portal />)

    expect(await screen.findByText('当前客户：甲方科技有限公司')).toBeTruthy()
    expect(screen.getByTestId('portal-title').textContent).toBe('客户门户')

    // 汇总卡片：项目 2 / 未关闭风险 7（极危 1、高危 2、中危 3、低危 1）/ 报告 3
    const projectCard = screen.getByText('项目数量').closest('.MuiCard-root')
    expect(within(projectCard).getByText('2')).toBeTruthy()
    const riskCard = screen.getAllByText('未关闭风险')[0].closest('.MuiCard-root')
    expect(within(riskCard).getByText('7')).toBeTruthy()
    expect(within(riskCard).getByText('极危 1')).toBeTruthy()
    expect(within(riskCard).getByText('高危 2')).toBeTruthy()
    expect(within(riskCard).getByText('中危 3')).toBeTruthy()
    expect(within(riskCard).getByText('低危 1')).toBeTruthy()
    const reportCard = screen.getByText('报告数量').closest('.MuiCard-root')
    expect(within(reportCard).getByText('3')).toBeTruthy()

    // 项目与报告行
    expect(screen.getByText('核心业务系统')).toBeTruthy()
    expect(screen.getByText('P-1')).toBeTruthy()
    expect(screen.getByText('标准评估报告.html')).toBeTruthy()
    expect(portalApi.fetchPortalOverview).toHaveBeenCalledTimes(1)
    expect(portalApi.fetchPortalProjects).toHaveBeenCalledTimes(1)
    expect(portalApi.fetchPortalReports).toHaveBeenCalledTimes(1)
  })

  it('点击项目后加载并展示只读风险列表（项目→风险钻取）', async () => {
    render(<Portal />)
    await screen.findByText('核心业务系统')

    fireEvent.click(screen.getByRole('button', { name: '查看风险' }))

    await waitFor(() => {
      expect(portalApi.fetchPortalProjectFindings).toHaveBeenCalledWith(11, '')
    })
    expect(await screen.findByText('Log4j 远程代码执行漏洞')).toBeTruthy()
    expect(screen.getByText('项目风险：核心业务系统')).toBeTruthy()
    expect(screen.getByText('log4j-core')).toBeTruthy()
    expect(screen.getByText('2.14.1')).toBeTruthy()
    expect(screen.getByText('待确认')).toBeTruthy()
  })

  it('点击下载调用门户下载接口（带报告 id 与文件名）', async () => {
    render(<Portal />)
    await screen.findByText('标准评估报告.html')

    fireEvent.click(screen.getByRole('button', { name: /下载/ }))

    await waitFor(() => {
      expect(portalApi.downloadPortalReport).toHaveBeenCalledWith(21, '标准评估报告.html')
    })
  })

  it('加载失败时展示服务端可读错误（例如账号未绑定客户）', async () => {
    portalApi.fetchPortalOverview.mockRejectedValue(new Error('当前账号未绑定客户，请联系管理员'))
    portalApi.fetchPortalProjects.mockResolvedValue([])
    portalApi.fetchPortalReports.mockResolvedValue([])

    render(<Portal />)

    expect(await screen.findByText('当前账号未绑定客户，请联系管理员')).toBeTruthy()
    expect(screen.queryByText('我的项目')).toBeNull()
  })

  it('空项目/空报告有明确的空态', async () => {
    portalApi.fetchPortalOverview.mockResolvedValue({
      customerId: 5,
      customerName: '空客户',
      projectCount: 0,
      openFindings: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
      reportCount: 0,
    })
    portalApi.fetchPortalProjects.mockResolvedValue([])
    portalApi.fetchPortalReports.mockResolvedValue([])

    render(<Portal />)

    expect(await screen.findByText('暂无项目')).toBeTruthy()
    expect(screen.getByText('暂无报告')).toBeTruthy()
  })
})

describe('客户门户路由注册', () => {
  it('/portal 为独立门户壳（不经过 Layout/CustomerGate，不进业务导航）', () => {
    const route = PAGE_ROUTES.find((item) => item.path === '/portal')
    expect(route).toBeTruthy()
    expect(route.gate).toBe('none')
    expect(route.nav).toBe(false)
    expect(route.shell).toBe('portal')
  })
})
