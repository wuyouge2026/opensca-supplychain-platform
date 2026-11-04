import React from 'react'
import { MemoryRouter, useLocation } from 'react-router-dom'
import { render, screen, fireEvent } from '@testing-library/react'
import { describe, expect, it, vi, beforeEach } from 'vitest'

/**
 * R1 仪表板快捷入口卡：补偿四级流程导航下的高频操作路径——
 * 一屏直达 4 个高频动作（发起扫描/风险中心/报告中心/客户中心）。
 */
const api = {
  checkBackendStatus: vi.fn(),
  request: vi.fn(),
  // 2026-11-04 合并后 Dashboard 主数据走 api.get('/enterprise/dashboard')；
  // 快捷入口用例不关心大盘数据，默认让接口 reject（页面渲染错误 Alert，不影响快捷卡）
  api: { get: vi.fn() },
  // 客户上下文导出（useActiveCustomer hook 依赖）
  getActiveCustomerId: () => '',
  setActiveCustomerId: vi.fn(),
  ACTIVE_CUSTOMER_EVENT: 'activecustomerchanged',
  ACTIVE_CUSTOMER_KEY: 'activeCustomerId',
}
vi.mock('../api/client', () => api)
vi.mock('../sdk/request', () => ({ default: { get: vi.fn().mockResolvedValue({ data: {} }), post: vi.fn().mockResolvedValue({ data: {} }) } }))
// jsdom 无 canvas：ECharts 只作为装饰性图表存在，本用例只验证快捷卡跳转，
// 用空壳组件替掉图表实例（同时避开 zrender dispose 在 jsdom 下的 clearRect 异常）
vi.mock('echarts-for-react/lib/core', () => ({
  default: () => <div data-testid="echarts-stub" />,
}))

const Dashboard = (await import('../pages/Dashboard')).default

beforeEach(() => {
  vi.clearAllMocks()
  api.checkBackendStatus.mockResolvedValue({ online: false })
  api.api.get.mockReset()
  api.api.get.mockRejectedValue(new Error('offline'))
})

// 面包屑/跳转断言用：把当前 location.pathname 暴露到 DOM，避免依赖路由渲染整棵树
function LocationProbe() {
  const location = useLocation()
  return <div data-testid="location-probe">{location.pathname}</div>
}

function renderDash(initialPath = '/') {
  return render(
    <MemoryRouter initialEntries={[initialPath]}>
      <Dashboard />
      <LocationProbe />
    </MemoryRouter>,
  )
}

const QUICK_LINKS = [
  ['发起扫描', '上传制品或仓库扫描', '/scans'],
  ['风险中心', '查看与处置风险发现', '/risks'],
  ['报告中心', '综合/整体/技术报告', '/reports'],
  ['客户中心', '客户与软件管理', '/customers'],
]

describe('仪表板 · 快捷入口卡（R1）', () => {
  it('渲染 4 张快捷入口卡（标题 + 说明文案）', () => {
    renderDash()
    for (const [label, note] of QUICK_LINKS) {
      expect(screen.getByText(label)).toBeTruthy()
      expect(screen.getByText(note)).toBeTruthy()
    }
  })

  it.each(QUICK_LINKS)('点击「%s」卡跳转到对应路径', (label, _note, path) => {
    renderDash()
    fireEvent.click(screen.getByText(label))
    expect(screen.getByTestId('location-probe').textContent).toBe(path)
  })
})
