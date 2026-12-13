import React from 'react'
import { MemoryRouter } from 'react-router-dom'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { describe, expect, it, vi, beforeEach } from 'vitest'

/**
 * 全局客户切换器（"数据随客户走"）：
 * - 加载客户列表并渲染"全部客户"默认项；
 * - 切换客户写入 localStorage + 派发全局事件（页面据此重拉数据）；
 * - 客户列表加载失败不阻塞控件。
 */

const { fetchCustomersMock, setActiveSpy } = vi.hoisted(() => ({
  fetchCustomersMock: vi.fn(),
  setActiveSpy: vi.fn(),
}))

vi.mock('../api/client', () => ({
  fetchCustomers: fetchCustomersMock,
  setActiveCustomerId: setActiveSpy,
  ACTIVE_CUSTOMER_EVENT: 'activecustomerchanged',
}))

const CustomerSwitcher = (await import('./CustomerSwitcher')).default

beforeEach(() => {
  vi.clearAllMocks()
  window.localStorage.clear()
})

describe('CustomerSwitcher', () => {
  it('渲染客户列表与默认「全部客户」', async () => {
    fetchCustomersMock.mockResolvedValue([
      { id: 1, name: '某科技有限公司' },
      { id: 2, name: '某医院' },
    ])
    render(<MemoryRouter><CustomerSwitcher /></MemoryRouter>)
    await waitFor(() => expect(fetchCustomersMock).toHaveBeenCalled())
    // MUI Select 收起时菜单选项不在 DOM：点开后断言选项
    fireEvent.mouseDown(screen.getByRole('combobox'))
    await waitFor(() => expect(screen.getByText('某科技有限公司')).toBeTruthy())
    expect(screen.getByText('某医院')).toBeTruthy()
    expect(screen.getByTestId('customer-switcher')).toBeTruthy()
  })

  it('选择客户：写入激活上下文（localStorage + 事件）', async () => {
    fetchCustomersMock.mockResolvedValue([{ id: 1, name: '某科技有限公司' }])
    render(<MemoryRouter><CustomerSwitcher /></MemoryRouter>)
    await waitFor(() => expect(fetchCustomersMock).toHaveBeenCalled())
    fireEvent.mouseDown(screen.getByRole('combobox'))
    fireEvent.click(await screen.findByRole('option', { name: '某科技有限公司' }))
    await waitFor(() => expect(setActiveSpy).toHaveBeenCalledWith('1'))
  })

  it('客户接口失败：控件仍渲染（全部客户兜底）', async () => {
    fetchCustomersMock.mockRejectedValue(new Error('offline'))
    render(<MemoryRouter><CustomerSwitcher /></MemoryRouter>)
    await waitFor(() => expect(screen.getByTestId('customer-switcher')).toBeTruthy())
  })
})

/**
 * C5 / R24：「全部客户」= 租户全量视角，仅管理员可切。判定只读角色集合，
 * `roles: ['USER']` + `role: 'ADMIN'` 必须收敛成普通用户（单值 role 只是展示字段）。
 */
describe('CustomerSwitcher · 「全部客户」入口按角色集合显隐', () => {
  function renderSwitcherWith(user) {
    if (user) window.localStorage.setItem('user', JSON.stringify(user))
    fetchCustomersMock.mockResolvedValue([{ id: 1, name: '某科技有限公司' }])
    return render(<MemoryRouter><CustomerSwitcher /></MemoryRouter>)
  }

  it('无会话缓存：不渲染「全部客户」（最小权限）', async () => {
    renderSwitcherWith(null)
    await waitFor(() => expect(fetchCustomersMock).toHaveBeenCalled())
    expect(screen.queryAllByText('全部客户')).toHaveLength(0)
  })

  it('旧后端响应只有单值 role=ADMIN：渲染「全部客户」', async () => {
    renderSwitcherWith({ username: 'admin', role: 'ADMIN' })
    await waitFor(() => expect(fetchCustomersMock).toHaveBeenCalled())
    expect(screen.queryAllByText('全部客户').length).toBeGreaterThan(0)
  })

  it('双角色 USER+ADMIN：渲染「全部客户」', async () => {
    renderSwitcherWith({ username: 'admin', roles: ['USER', 'ADMIN'] })
    await waitFor(() => expect(fetchCustomersMock).toHaveBeenCalled())
    expect(screen.queryAllByText('全部客户').length).toBeGreaterThan(0)
  })

  it('集合只有 USER、单值 role=ADMIN：不渲染（不裸判 role）', async () => {
    renderSwitcherWith({ username: 'demoted', role: 'ADMIN', roles: ['USER'] })
    await waitFor(() => expect(fetchCustomersMock).toHaveBeenCalled())
    expect(screen.queryAllByText('全部客户')).toHaveLength(0)
  })
})
