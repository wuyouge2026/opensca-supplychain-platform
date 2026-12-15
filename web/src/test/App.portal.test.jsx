import React from 'react'
import { render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import App from '../App'

/**
 * App 级客户门户路由测试：
 * 门户账号（CUSTOMER 且非 ADMIN）进入 /portal 时不得渲染业务 Layout（其客户切换器会请求 /customers，
 * 后端对门户账号返回 403），并且访问 "/" 也会被导回 /portal。
 */

const portalApi = vi.hoisted(() => ({
  fetchPortalOverview: vi.fn(),
  fetchPortalProjects: vi.fn(),
  fetchPortalProjectFindings: vi.fn(),
  fetchPortalReports: vi.fn(),
  downloadPortalReport: vi.fn(),
}))

const clientSpies = vi.hoisted(() => ({
  verifySession: vi.fn(),
  clearAuthToken: vi.fn(),
  fetchCustomers: vi.fn(),
}))

vi.mock('../api/portal', () => portalApi)

vi.mock('../api/client', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    verifySession: clientSpies.verifySession,
    clearAuthToken: clientSpies.clearAuthToken,
    fetchCustomers: clientSpies.fetchCustomers,
  }
})

beforeEach(() => {
  window.localStorage.clear()
  vi.clearAllMocks()
  portalApi.fetchPortalOverview.mockResolvedValue({
    customerId: 5,
    customerName: '甲方科技有限公司',
    projectCount: 1,
    openFindings: { total: 2, critical: 0, high: 1, medium: 1, low: 0 },
    reportCount: 1,
  })
  portalApi.fetchPortalProjects.mockResolvedValue([
    { id: 11, name: '核心业务系统', code: 'P-1', status: 'ACTIVE', openFindings: 2, lastScanAt: null },
  ])
  portalApi.fetchPortalReports.mockResolvedValue([
    { id: 21, name: '标准评估报告.html', format: 'html', createdAt: '2026-12-02T08:00:00Z' },
  ])
  portalApi.fetchPortalProjectFindings.mockResolvedValue([])
  clientSpies.verifySession.mockResolvedValue({
    id: 11,
    username: 'cust',
    displayName: '客户员工',
    role: 'CUSTOMER',
    roles: ['CUSTOMER'],
  })
})

afterEach(() => {
  window.localStorage.clear()
})

describe('App · 客户门户会话', () => {
  it('已登录门户账号访问 /portal：渲染门户且不请求业务接口（不渲染 Layout）', async () => {
    window.localStorage.setItem('token', 'portal-token')
    window.localStorage.setItem('user', JSON.stringify({
      username: 'cust', role: 'CUSTOMER', roles: ['CUSTOMER'], displayName: '客户员工',
    }))

    render(
      <MemoryRouter initialEntries={['/portal']}>
        <App />
      </MemoryRouter>,
    )

    expect(await screen.findByTestId('portal-title')).toBeTruthy()
    expect(await screen.findByText('核心业务系统')).toBeTruthy()
    expect(portalApi.fetchPortalOverview).toHaveBeenCalled()
    // 关键：没有渲染 Layout 内的客户切换器，也就不会触发 /customers 的 403 请求
    expect(clientSpies.fetchCustomers).not.toHaveBeenCalled()
  })

  it('已登录门户账号访问业务首页 "/"：被导回 /portal，仍不触发业务接口', async () => {
    window.localStorage.setItem('token', 'portal-token')
    window.localStorage.setItem('user', JSON.stringify({
      username: 'cust', role: 'CUSTOMER', roles: ['CUSTOMER'], displayName: '客户员工',
    }))

    render(
      <MemoryRouter initialEntries={['/']}>
        <App />
      </MemoryRouter>,
    )

    expect(await screen.findByTestId('portal-title')).toBeTruthy()
    await waitFor(() => {
      expect(portalApi.fetchPortalOverview).toHaveBeenCalled()
    })
    expect(clientSpies.fetchCustomers).not.toHaveBeenCalled()
  })
})
