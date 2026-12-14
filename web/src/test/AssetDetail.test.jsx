import React from 'react'
import { render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import AssetDetail from '../pages/AssetDetail'
import { fetchAssetDetail, fetchFindings } from '../api/client'

vi.mock('../api/client', () => ({
  fetchAssetDetail: vi.fn(),
  fetchFindings: vi.fn(),
}))

const ASSET = {
  id: 7,
  name: 'lodash',
  version: '4.17.20',
  ecosystem: 'npm',
  license: 'MIT',
  score: 92,
  vulns: 1,
  critical: 0,
}

const FINDINGS = [
  {
    id: 101,
    title: 'lodash 原型污染',
    severity: 'high',
    status: 'OPEN',
    componentName: 'lodash',
    componentVersion: '4.17.20',
    assetId: 7,
    createdAt: '2026-01-01T00:00:00Z',
  },
]

function renderPage() {
  return render(
    <MemoryRouter initialEntries={['/assets/7']}>
      <Routes>
        <Route path="/assets/:assetId" element={<AssetDetail />} />
      </Routes>
    </MemoryRouter>,
  )
}

/**
 * 资产详情页的风险列表。
 *
 * 回归背景（P0）：此前是 `fetchFindings()` 拉全量风险，再在浏览器里按 componentName
 * 比字符串过滤——名字写法一变就漏、同项目同名组件会串台，还要把整库风险下载到前端。
 * 现在必须按 `assetId` 走服务端过滤（finding.asset_id 由扫描入库/回填写入）。
 */
describe('资产详情 · 该资产的风险', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    fetchAssetDetail.mockResolvedValue(ASSET)
    fetchFindings.mockResolvedValue(FINDINGS)
  })

  it('按 assetId 取风险_不再拉全量再按组件名过滤', async () => {
    renderPage()

    await waitFor(() => expect(fetchFindings).toHaveBeenCalledWith({ assetId: '7' }))
  })

  it('渲染本资产的风险行与标题', async () => {
    renderPage()

    await waitFor(() => expect(screen.getByText('lodash 原型污染')).toBeTruthy())
    expect(screen.getByText('关联漏洞（1）')).toBeTruthy()
  })

  it('没有关联风险时说明非组件级发现不归属资产', async () => {
    fetchFindings.mockResolvedValue([])

    renderPage()

    await waitFor(() => expect(screen.getByText('关联漏洞（0）')).toBeTruthy())
    expect(screen.getByText(/文件、配置、密钥类发现不归属任何资产/)).toBeTruthy()
  })
})
