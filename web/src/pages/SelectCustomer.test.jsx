import React from 'react'
import { MemoryRouter } from 'react-router-dom'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { describe, expect, it, vi, beforeEach } from 'vitest'

/**
 * 客户选择门页：
 * - 客户卡片渲染与搜索过滤；
 * - 点卡片即写激活上下文并跳工作台；
 * - ADMIN 才有"全部客户视角"入口；
 * - 新建客户提交后自动进入。
 */

const { fetchCustomersMock, createCustomerMock, setActiveSpy } = vi.hoisted(() => ({
  fetchCustomersMock: vi.fn(),
  createCustomerMock: vi.fn(),
  setActiveSpy: vi.fn(),
}))

vi.mock('../api/client', () => ({
  fetchCustomers: fetchCustomersMock,
  createCustomer: createCustomerMock,
  setActiveCustomerId: setActiveSpy,
}))

const SelectCustomer = (await import('./SelectCustomer')).default

const CUSTOMERS = [
  { id: 1, name: '某科技有限公司', code: 'TECH-001', industry: '信息技术' },
  { id: 2, name: '某医院', code: 'HOS-002', industry: '医疗' },
]

function renderPage() {
  return render(
    <MemoryRouter>
      <SelectCustomer />
    </MemoryRouter>,
  )
}

function setUser(user) {
  localStorage.setItem('user', JSON.stringify(user))
}

beforeEach(() => {
  vi.clearAllMocks()
  window.localStorage.clear()
  fetchCustomersMock.mockResolvedValue(CUSTOMERS)
  createCustomerMock.mockImplementation((payload) =>
    Promise.resolve({ id: 99, name: payload.name }))
})

describe('SelectCustomer · 客户选择门页', () => {
  it('渲染客户卡片（名称/编号/行业）', async () => {
    setUser({ username: 'tester', role: 'USER', roles: ['USER'] })
    renderPage()
    await waitFor(() => expect(screen.getByText('某科技有限公司')).toBeTruthy())
    expect(screen.getByText(/TECH-001/)).toBeTruthy()
    expect(screen.getByText(/信息技术/)).toBeTruthy()
  })

  it('USER 不显示"全部客户视角"入口；ADMIN 显示', async () => {
    setUser({ username: 'tester', role: 'USER', roles: ['USER'] })
    renderPage()
    await waitFor(() => expect(screen.getByText('某科技有限公司')).toBeTruthy())
    expect(screen.queryByTestId('select-customer-all')).toBeNull()

    setUser({ username: 'admin', role: 'ADMIN' })
    renderPage()
    await waitFor(() => expect(screen.getAllByTestId('select-customer-all').length).toBeGreaterThan(0))
  })

  it('双角色 USER+ADMIN：显示"全部客户视角"（迁移新增的能力）', async () => {
    setUser({ username: 'admin', roles: ['USER', 'ADMIN'] })
    renderPage()
    await waitFor(() => expect(screen.getByTestId('select-customer-all')).toBeTruthy())
  })

  it('集合只有 USER、单值 role=ADMIN：不显示"全部客户视角"（不裸判 role）', async () => {
    setUser({ username: 'demoted', role: 'ADMIN', roles: ['USER'] })
    renderPage()
    await waitFor(() => expect(screen.getByText('某科技有限公司')).toBeTruthy())
    expect(screen.queryByTestId('select-customer-all')).toBeNull()
  })

  it('搜索过滤：按名称命中卡片，无命中显示空态', async () => {
    setUser({ username: 'tester', role: 'USER', roles: ['USER'] })
    renderPage()
    await waitFor(() => expect(screen.getByText('某科技有限公司')).toBeTruthy())
    const searchBox = screen.getByPlaceholderText('搜索客户名称 / 编号')
    fireEvent.change(searchBox, { target: { value: '医院' } })
    expect(screen.queryByText('某科技有限公司')).toBeNull()
    expect(screen.getByText('某医院')).toBeTruthy()
    fireEvent.change(searchBox, { target: { value: '不存在的客户' } })
    expect(screen.getByText(/没有匹配的客户/)).toBeTruthy()
  })

  it('点击客户卡片：写入激活客户（由页面负责跳转 /）', async () => {
    setUser({ username: 'tester', role: 'USER', roles: ['USER'] })
    renderPage()
    fireEvent.click(await screen.findByText('某科技有限公司'))
    await waitFor(() => expect(setActiveSpy).toHaveBeenCalledWith('1'))
  })

  it('新建客户：提交后调用接口并自动进入新客户', async () => {
    setUser({ username: 'tester', role: 'USER', roles: ['USER'] })
    renderPage()
    await waitFor(() => expect(screen.getByTestId('select-customer-create')).toBeTruthy())
    fireEvent.click(screen.getByTestId('select-customer-create'))
    fireEvent.change(screen.getByLabelText(/客户名称/), { target: { value: '某集团' } })
    // 客户简介：报告"客户概况"章字段，建档时一并填写
    fireEvent.change(screen.getByLabelText(/客户简介/), { target: { value: '某集团下属科技公司，承担核心业务系统运营' } })
    fireEvent.click(screen.getByTestId('select-customer-create-submit'))
    await waitFor(() => expect(createCustomerMock).toHaveBeenCalled())
    expect(createCustomerMock.mock.calls[0][0]).toMatchObject({
      name: '某集团',
      description: '某集团下属科技公司，承担核心业务系统运营',
    })
    await waitFor(() => expect(setActiveSpy).toHaveBeenCalledWith('99'))
  })

  it('新建客户名称为空：前端拦下不发请求', async () => {
    setUser({ username: 'tester', role: 'USER', roles: ['USER'] })
    renderPage()
    fireEvent.click(await screen.findByTestId('select-customer-create'))
    fireEvent.click(screen.getByTestId('select-customer-create-submit'))
    await waitFor(() => expect(screen.getByText('请输入客户名称')).toBeTruthy())
    expect(createCustomerMock).not.toHaveBeenCalled()
  })
})
