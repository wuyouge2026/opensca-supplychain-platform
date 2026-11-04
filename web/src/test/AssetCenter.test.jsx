import React from 'react'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import AssetCenter, { summarizeLicenses } from '../pages/AssetCenter'
import { fetchAssets } from '../api/client'

vi.mock('../api/client', () => ({
  getActiveCustomerId: () => '',
  setActiveCustomerId: vi.fn(),
  ACTIVE_CUSTOMER_EVENT: 'activecustomerchanged',
  ACTIVE_CUSTOMER_KEY: 'activeCustomerId',
  fetchAssets: vi.fn(),
}))

// 资产中心两个按钮原本都是死按钮：导出 CSV（前端生成）、许可证分析（现场统计）。

const ASSETS = [
  { id: 1, name: 'lodash', version: '4.17.21', ecosystem: 'npm', vulns: 5, critical: 2, score: 92, license: 'MIT' },
  { id: 2, name: 'log4j-core', version: '2.14.1', ecosystem: 'Java', vulns: 8, critical: 4, score: 95, license: 'Apache 2.0' },
  { id: 3, name: 'x', version: '1.0.0', ecosystem: 'npm', vulns: 1, critical: 0, score: 10, license: 'MIT' },
]

function renderPage() {
  return render(
    <MemoryRouter>
      <AssetCenter />
    </MemoryRouter>,
  )
}

describe('资产中心 · 许可证分析 / 导出 CSV', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    fetchAssets.mockResolvedValue(ASSETS)
    URL.createObjectURL = vi.fn(() => 'blob:mock')
    URL.revokeObjectURL = vi.fn()
  })

  it('summarizeLicenses_按组件数降序统计并汇总漏洞', () => {
    const summary = summarizeLicenses(ASSETS.map((a) => ({ ...a })))

    expect(summary).toEqual([
      { license: 'MIT', components: 2, vulns: 6, critical: 2 },
      { license: 'Apache 2.0', components: 1, vulns: 8, critical: 4 },
    ])
  })

  it('summarizeLicenses_许可证缺失_归到未声明', () => {
    const summary = summarizeLicenses([{ name: 'a', vulns: 0, critical: 0 }])

    expect(summary).toEqual([{ license: '未声明', components: 1, vulns: 0, critical: 0 }])
  })

  it('点击"导出 CSV"会生成 CSV 并触发下载', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByText('lodash')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('asset-export-csv'))

    expect(URL.createObjectURL).toHaveBeenCalledTimes(1)
  })

  it('点击"许可证分析"打开统计弹窗', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByText('lodash')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('asset-license-analysis'))

    const dialog = screen.getByRole('dialog')
    expect(dialog).toBeTruthy()
    expect(dialog.textContent).toContain('MIT')
    expect(dialog.textContent).toContain('Apache 2.0')
    expect(dialog.textContent).toContain('统计口径')
  })

  it('列表加载失败时展示可读错误', async () => {
    fetchAssets.mockRejectedValue(new Error('资产数据加载失败'))

    renderPage()

    await waitFor(() => expect(screen.getByText('资产数据加载失败')).toBeTruthy())
  })
})
