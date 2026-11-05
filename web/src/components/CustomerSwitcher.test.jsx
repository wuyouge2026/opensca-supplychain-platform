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
