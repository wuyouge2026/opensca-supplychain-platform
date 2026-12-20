import React from 'react'
import { render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import SupplierDetail from '../pages/SupplierDetail'
import { fetchSupplierDetail } from '../api/client'

vi.mock('../api/client', () => ({
  fetchSupplierDetail: vi.fn(),
}))

// SupplierDetail 曾整页渲染 mockSupplier 硬编码假数据（Apache Software Foundation /
// rating / website / scoreHistory 全是编造）。这里锁定接真后的契约：
// 只渲染后端 SupplierDto（id/name/code/contact/status/packages/risks/score/level）
// 的真实键；404 给可读提示；任何假数据出现即为回归。
const DTO = {
  id: 7,
  name: '统信软件',
  code: 'UOS',
  contact: 'contact@uos.cn',
  status: 'ACTIVE',
  packages: 12,
  risks: 5,
  score: 86,
  level: 'low',
}

function renderPage(supplierId = '7') {
  return render(
    <MemoryRouter initialEntries={[`/suppliers/${supplierId}`]}>
      <Routes>
        <Route path="/suppliers/:supplierId" element={<SupplierDetail />} />
      </Routes>
    </MemoryRouter>,
  )
}

describe('供应商详情 · 接真数据', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('渲染后端 SupplierDto 的名称/score/level/risks，不渲染编造字段', async () => {
    fetchSupplierDetail.mockResolvedValue(DTO)
    renderPage()

    expect(await screen.findByText('统信软件')).toBeVisible()
    expect(screen.getByText('86')).toBeVisible() // score
    expect(screen.getByText('评级 低')).toBeVisible() // rating→level（DTO 无 rating）
    expect(screen.getByText('5')).toBeVisible() // risks
    expect(screen.getByText('contact@uos.cn')).toBeVisible() // contact
    expect(screen.getByText('正常')).toBeVisible() // status=ACTIVE
    // DTO 没有的键不渲染：网站（website）与评分趋势（scoreHistory）块必须消失
    expect(screen.queryByText('网站')).toBeNull()
    expect(screen.queryByText('评分趋势')).toBeNull()
    expect(fetchSupplierDetail).toHaveBeenCalledWith('7')
  })

  it('后端 404 时展示「供应商不存在或已被删除」与返回按钮，无任何假数据', async () => {
    const err = new Error('Not Found')
    err.status = 404
    fetchSupplierDetail.mockRejectedValue(err)
    renderPage()

    expect(await screen.findByText('供应商不存在或已被删除')).toBeVisible()
    expect(screen.getByText('返回供应商列表')).toBeVisible()
    expect(screen.queryByText('Apache Software Foundation')).toBeNull()
    expect(screen.queryByText('统信软件')).toBeNull()
  })

  it('加载中展示「加载中…」', async () => {
    fetchSupplierDetail.mockReturnValue(new Promise(() => {}))
    renderPage()

    expect(screen.getByText('加载中…')).toBeVisible()
    await waitFor(() => expect(fetchSupplierDetail).toHaveBeenCalledTimes(1))
  })
})
