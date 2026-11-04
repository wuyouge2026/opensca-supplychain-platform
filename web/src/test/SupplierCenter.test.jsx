import React from 'react'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import SupplierCenter from '../pages/SupplierCenter'
import { fetchSuppliers, upsertSupplier } from '../api/client'

vi.mock('../api/client', () => ({
  getActiveCustomerId: () => '',
  setActiveCustomerId: vi.fn(),
  ACTIVE_CUSTOMER_EVENT: 'activecustomerchanged',
  ACTIVE_CUSTOMER_KEY: 'activeCustomerId',
  fetchSuppliers: vi.fn(),
  upsertSupplier: vi.fn(),
}))

// 「添加供应商」原本是个没有 onClick 的死按钮。这里锁定修复后的契约：
// 打开表单 → 前端拦空名称 → 只提交后端 UpsertSupplierRequest 的白名单字段 →
// 成功后刷新列表并提示；失败时展示可读错误且不关闭弹窗。

const SEED = [{ id: 1, name: 'Apache Software Foundation', code: 'apache', status: 'ACTIVE' }]

function renderPage() {
  return render(
    <MemoryRouter>
      <SupplierCenter />
    </MemoryRouter>,
  )
}

async function openDialog() {
  renderPage()
  await waitFor(() => expect(fetchSuppliers).toHaveBeenCalled())
  fireEvent.click(screen.getByLabelText('supplier-create-open'))
  return screen.getByRole('dialog')
}

describe('供应商中心 · 添加供应商', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    fetchSuppliers.mockResolvedValue(SEED)
  })

  it('列表渲染后端返回的供应商', async () => {
    renderPage()

    await waitFor(() => expect(screen.getByText('Apache Software Foundation')).toBeTruthy())
  })

  it('点击"添加供应商"打开表单弹窗', async () => {
    const dialog = await openDialog()

    expect(dialog).toBeTruthy()
    expect(screen.getByLabelText(/供应商名称/)).toBeTruthy()
    expect(screen.getByLabelText('supplier-create-submit')).toBeTruthy()
  })

  it('名称为空时前端拦下，不发请求', async () => {
    await openDialog()

    fireEvent.click(screen.getByLabelText('supplier-create-submit'))

    await waitFor(() => expect(screen.getByText('请输入供应商名称')).toBeTruthy())
    expect(upsertSupplier).not.toHaveBeenCalled()
  })

  it('提交时只发送后端白名单字段，成功后关闭弹窗并刷新列表', async () => {
    upsertSupplier.mockResolvedValue({ id: 2, name: '新供应商' })
    await openDialog()

    fireEvent.change(screen.getByLabelText(/供应商名称/), { target: { value: '  新供应商  ' } })
    fireEvent.change(screen.getByLabelText('供应商编号'), { target: { value: 'NEW-01' } })
    fireEvent.change(screen.getByLabelText('联系方式'), { target: { value: 'a@b.com' } })
    fireEvent.click(screen.getByLabelText('supplier-create-submit'))

    await waitFor(() => expect(upsertSupplier).toHaveBeenCalledTimes(1))
    expect(upsertSupplier.mock.calls[0][0]).toEqual({
      name: '新供应商',
      code: 'NEW-01',
      contact: 'a@b.com',
      status: 'ACTIVE',
    })
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    await waitFor(() => expect(fetchSuppliers).toHaveBeenCalledTimes(2))
    expect(screen.getByText(/供应商「新供应商」已添加/)).toBeTruthy()
  })

  it('创建失败时展示可读错误且不关闭弹窗', async () => {
    upsertSupplier.mockRejectedValue(new Error('供应商名称不能为空'))
    await openDialog()

    fireEvent.change(screen.getByLabelText(/供应商名称/), { target: { value: 'X' } })
    fireEvent.click(screen.getByLabelText('supplier-create-submit'))

    await waitFor(() => expect(screen.getByText('供应商名称不能为空')).toBeTruthy())
    expect(screen.getByRole('dialog')).toBeTruthy()
  })

  it('列表加载失败时展示可读错误', async () => {
    fetchSuppliers.mockRejectedValue(new Error('供应商数据加载失败'))

    renderPage()

    await waitFor(() => expect(screen.getByText('供应商数据加载失败')).toBeTruthy())
  })
})
