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
  { id: 1, name: '某航空公司', code: 'CUST-1', industry: '民航', softwareCount: 2, assessmentCount: 1, createdAt: '2026-11-02T10:00:00Z' },
]

const CUSTOMER_DETAIL = {
  id: 1,
  name: '某航空公司',
  code: 'CUST-1',
  contact: '张工',
  industry: '民航',
  createdAt: '2026-11-02T10:00:00Z',
  softwares: [
    { id: 50, name: '订座系统', supplierName: '中航信', lastScanStatus: 'COMPLETED' },
  ],
  assessments: [
    { assessmentId: 8, name: '某航空公司 管理评估', status: 'DRAFT', softwareCount: 2 },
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
  api.fetchChecklistTemplates.mockResolvedValue([
    { id: 1, name: '供应链检查表', versions: [{ id: 9, status: 'RELEASED', versionNo: 1 }] },
  ])
  api.linkSoftwareToCustomer.mockResolvedValue(CUSTOMER_DETAIL)
  api.generateCustomerReport.mockResolvedValue({ reportId: 301, objectKey: 'customer-reports/1/1/x.docx', sizeBytes: 12345 })
})

describe('客户中心（客户维度 P1）', () => {
  it('客户列表渲染：名称/软件数/管理评估数', async () => {
    renderCenter()
    expect(await screen.findByText('某航空公司')).toBeTruthy()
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
    expect(screen.getByText('某航空公司 管理评估')).toBeTruthy()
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
    fireEvent.click(await screen.findByText((c, el) => el?.tagName === 'LI' && c.includes('供应链检查表')))
    fireEvent.click(screen.getByRole('button', { name: '创建评估' }))
    await waitFor(() => {
      const payload = api.createChecklistAssessment.mock.calls[0][0]
      expect(payload.scope).toBe('CUSTOMER')
      expect(String(payload.customerId)).toBe('1')
    })
  })

  it('生成整体报告：调用 generateCustomerReport', async () => {
    renderDetail()
    fireEvent.click(await screen.findByText('生成整体报告'))
    await waitFor(() => expect(api.generateCustomerReport).toHaveBeenCalledTimes(1))
    expect(api.generateCustomerReport.mock.calls[0][0]).toBe('1')
  })
})
