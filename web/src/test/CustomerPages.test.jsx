import React from 'react'
import { MemoryRouter, Routes, Route } from 'react-router-dom'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { describe, expect, it, vi, beforeEach } from 'vitest'

/**
 * 客户中心 P1 冒烟（opensca 仓适配版）：import 路径指向 ../pages/*。
 */
const api = {
  getActiveCustomerId: () => '',
  setActiveCustomerId: vi.fn(),
  ACTIVE_CUSTOMER_EVENT: 'activecustomerchanged',
  ACTIVE_CUSTOMER_KEY: 'activeCustomerId',
  fetchCustomers: vi.fn(),
  fetchCustomer: vi.fn(),
  createCustomer: vi.fn(),
  updateCustomer: vi.fn(),
  deleteCustomer: vi.fn(),
  linkSoftwareToCustomer: vi.fn(),
  createChecklistAssessment: vi.fn(),
  fetchChecklistTemplates: vi.fn(),
  fetchProjects: vi.fn(),
  fetchReports: vi.fn(),
  getReportDownloadUrl: vi.fn(),
  downloadWithAuth: vi.fn(),
  generateCompositeReport: vi.fn(),
  generateCustomerReport: vi.fn(),
}

vi.mock('../api/client', () => api)

const CustomerCenter = (await import('../pages/CustomerCenter')).default
const CustomerDetail = (await import('../pages/CustomerDetail')).default

const CUSTOMERS = [
  { id: 1, name: '某科技有限公司', code: 'CUST-1', industry: '信息技术', softwareCount: 2, assessmentCount: 1, createdAt: '2026-11-02T10:00:00Z' },
]

const CUSTOMER_DETAIL = {
  id: 1,
  name: '某科技有限公司',
  code: 'CUST-1',
  contact: '张工',
  industry: '信息技术',
  createdAt: '2026-11-02T10:00:00Z',
  softwares: [
    { id: 50, name: '订座系统', supplierName: '中航信', lastScanStatus: 'COMPLETED' },
  ],
  assessments: [
    { assessmentId: 8, name: '某科技有限公司 管理评估', status: 'DRAFT', softwareCount: 2 },
  ],
}

function renderCenter() {
  return render(<MemoryRouter><CustomerCenter /></MemoryRouter>)
}

function renderDetail() {
  return render(
    <MemoryRouter initialEntries={['/customers/1']}>
      <Routes>
        <Route path="/customers/:customerId" element={<CustomerDetail />} />
      </Routes>
    </MemoryRouter>,
  )
}

beforeEach(() => {
  vi.clearAllMocks()
  // R4：管理评估等写入口仅 ADMIN 可见——测试以管理员身份运行
  localStorage.setItem('user', JSON.stringify({ username: 'admin', role: 'ADMIN' }))
  api.fetchCustomers.mockResolvedValue(CUSTOMERS)
  api.fetchCustomer.mockResolvedValue(CUSTOMER_DETAIL)
  api.createCustomer.mockResolvedValue({ id: 2, name: '新客户' })
  api.createChecklistAssessment.mockResolvedValue({ assessmentId: 99 })
  api.fetchProjects.mockResolvedValue([{ id: 77, name: '待登记软件' }])
  // 契约对齐后端 listTemplates：扁平 latestVersion 结构（修复下拉为空的历史 bug）
  api.fetchChecklistTemplates.mockResolvedValue([
    { id: 1, name: '供应链安全检查表', latestVersion: { versionId: 9, status: 'RELEASED', versionNo: 1, itemCount: 42 } },
  ])
  api.linkSoftwareToCustomer.mockResolvedValue(CUSTOMER_DETAIL)
  api.generateCustomerReport.mockResolvedValue({ reportId: 301, objectKey: 'customer-reports/1/1/x.docx', sizeBytes: 12345 })
})

describe('客户中心（客户维度 P1）', () => {
  it('客户列表渲染：名称/软件数/管理评估数', async () => {
    renderCenter()
    expect(await screen.findByText('某科技有限公司')).toBeTruthy()
    expect(screen.getByText('2')).toBeTruthy()
  })

  it('新建客户：提交后调用 createCustomer', async () => {
    renderCenter()
    fireEvent.click(await screen.findByText('新建客户'))
    fireEvent.change(await screen.findByLabelText('客户名称 *'), { target: { value: '新客户' } })
    fireEvent.click(screen.getByRole('button', { name: '创建' }))
    await waitFor(() => expect(api.createCustomer).toHaveBeenCalled())
    expect(api.createCustomer.mock.calls[0][0].name).toBe('新客户')
  })

  it('客户详情：聚合软件列表与管理评估列表', async () => {
    renderDetail()
    expect(await screen.findByText('订座系统')).toBeTruthy()
    expect(screen.getByText('某科技有限公司 管理评估')).toBeTruthy()
    expect(screen.getByText('发起管理评估')).toBeTruthy()
  })

  it('登记软件：调用 linkSoftwareToCustomer 并刷新', async () => {
    renderDetail()
    fireEvent.click(await screen.findByText('登记已有软件'))
    fireEvent.mouseDown(await screen.findByRole('combobox'))
    fireEvent.click(await screen.findByText('待登记软件'))
    fireEvent.click(screen.getByRole('button', { name: '登记' }))
    await waitFor(() => expect(api.linkSoftwareToCustomer).toHaveBeenCalledTimes(1))
    expect(api.linkSoftwareToCustomer.mock.calls[0][1]).toBe(77)
  })

  it('发起客户级管理评估：带 scope=CUSTOMER 与 customerId', async () => {
    renderDetail()
    fireEvent.click(await screen.findByText('发起管理评估'))
    await waitFor(() => expect(api.fetchChecklistTemplates).toHaveBeenCalled())
    fireEvent.mouseDown(screen.getAllByRole('combobox')[0])
    fireEvent.click(await screen.findByText((c, el) => el?.tagName === 'LI' && c.includes('供应链安全检查表')))
    fireEvent.click(screen.getByRole('button', { name: '创建评估' }))
    await waitFor(() => {
      const payload = api.createChecklistAssessment.mock.calls[0][0]
      expect(payload.scope).toBe('CUSTOMER')
      expect(String(payload.customerId)).toBe('1')
    })
  })

  it('删除客户（ADMIN）：零引用客户确认后调用 deleteCustomer（严格模式）', async () => {
    api.fetchCustomers.mockResolvedValue([
      { id: 1, name: '空客户', code: 'CUST-0', softwareCount: 0, assessmentCount: 0, createdAt: '2026-11-02T10:00:00Z' },
    ])
    api.deleteCustomer.mockResolvedValue({ deleted: true, cascade: false })
    renderCenter()
    fireEvent.click(await screen.findByTestId('customer-delete-1'))
    expect(screen.getByTestId('customer-delete-confirm')).toBeTruthy()
    fireEvent.click(screen.getByTestId('customer-delete-confirm'))
    await waitFor(() => expect(api.deleteCustomer).toHaveBeenCalledWith(1, { cascade: false }))
  })

  it('删除客户（有挂接数据）：出现严格/级联双按钮，级联按钮带 ?cascade=true', async () => {
    api.fetchCustomers.mockResolvedValue([
      { id: 1, name: '某科技有限公司', code: 'CUST-1', softwareCount: 2, assessmentCount: 1, createdAt: '2026-11-02T10:00:00Z' },
    ])
    api.deleteCustomer.mockResolvedValue({ deleted: true, cascade: true })
    renderCenter()
    fireEvent.click(await screen.findByTestId('customer-delete-1'))
    // 零引用用例的 customer-delete-confirm 不应出现；改双按钮
    expect(screen.queryByTestId('customer-delete-confirm')).toBeNull()
    expect(screen.getByTestId('customer-delete-strict')).toBeTruthy()
    expect(screen.getByTestId('customer-delete-cascade')).toBeTruthy()
    fireEvent.click(screen.getByTestId('customer-delete-cascade'))
    await waitFor(() => expect(api.deleteCustomer).toHaveBeenCalledWith(1, { cascade: true }))
  })

  it('删除客户（有挂接数据）：严格按钮仍走严格模式（后端会拒绝，提示先行处理）', async () => {
    api.fetchCustomers.mockResolvedValue([
      { id: 1, name: '某科技有限公司', code: 'CUST-1', softwareCount: 2, assessmentCount: 0, createdAt: '2026-11-02T10:00:00Z' },
    ])
    api.deleteCustomer.mockRejectedValue(new Error('客户下还有 2 个软件，请先迁移或删除'))
    renderCenter()
    fireEvent.click(await screen.findByTestId('customer-delete-1'))
    fireEvent.click(screen.getByTestId('customer-delete-strict'))
    await waitFor(() => expect(api.deleteCustomer).toHaveBeenCalledWith(1, { cascade: false }))
    expect(await screen.findByText('客户下还有 2 个软件，请先迁移或删除')).toBeTruthy()
    // 失败时对话框保持打开，可改选级联
    expect(screen.getByTestId('customer-delete-cascade')).toBeTruthy()
  })

  it('删除按钮（USER）：不可见（删除仅 ADMIN）', async () => {
    localStorage.setItem('user', JSON.stringify({ username: 'tester', role: 'USER', roles: ['USER'] }))
    renderCenter()
    await waitFor(() => expect(screen.getByText('某科技有限公司')).toBeTruthy())
    expect(screen.queryByTestId('customer-delete-1')).toBeNull()
  })

  it('删除按钮（双角色 USER+ADMIN）：可见（迁移新增的能力）', async () => {
    localStorage.setItem('user', JSON.stringify({ username: 'admin', roles: ['USER', 'ADMIN'] }))
    renderCenter()
    expect(await screen.findByTestId('customer-delete-1')).toBeTruthy()
  })

  it('删除按钮（集合只有 USER、单值 role=ADMIN）：不可见（不裸判 role）', async () => {
    localStorage.setItem('user', JSON.stringify({ username: 'demoted', role: 'ADMIN', roles: ['USER'] }))
    renderCenter()
    await waitFor(() => expect(screen.getByText('某科技有限公司')).toBeTruthy())
    expect(screen.queryByTestId('customer-delete-1')).toBeNull()
  })

  it('管理评估入口（集合只有 USER、单值 role=ADMIN）：不可见（不裸判 role）', async () => {
    localStorage.setItem('user', JSON.stringify({ username: 'demoted', role: 'ADMIN', roles: ['USER'] }))
    renderDetail()
    expect(await screen.findByText('订座系统')).toBeTruthy()
    expect(screen.queryByText('发起管理评估')).toBeNull()
  })

  it('生成整体报告：调用 generateCustomerReport', async () => {
    renderDetail()
    fireEvent.click(await screen.findByText('生成整体报告'))
    await waitFor(() => expect(api.generateCustomerReport).toHaveBeenCalledTimes(1))
    expect(api.generateCustomerReport.mock.calls[0][0]).toBe('1')
  })
})
