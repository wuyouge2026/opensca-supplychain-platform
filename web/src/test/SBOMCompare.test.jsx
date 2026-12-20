import React from 'react'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import SBOMCompare from '../pages/SBOMCompare'
import { fetchSbomProjects, compareSbom } from '../api/client'
import { useActiveCustomer } from '../hooks/useActiveCustomer'

vi.mock('../api/client', async (importOriginal) => ({
  ...(await importOriginal()),
  fetchSbomProjects: vi.fn(),
  compareSbom: vi.fn(),
}))

// 租户隔离：与 SBOM 中心同口径，列表必须带激活客户过滤
vi.mock('../hooks/useActiveCustomer', () => ({
  useActiveCustomer: vi.fn(() => ''),
}))
const hook = useActiveCustomer

// SBOMCompare 曾渲染 mockDiff/mockSbomVersions 硬编码假数据（虚构包名 / 虚构记录 id /
// 严重度 / 版本变化口径 / 组件总数全是编造）。这里锁定接真后的契约：
// 对齐 GET /api/sbom 与 GET /api/sbom/compare?base=&target= 的真实形状——
// changed/license_changed 是 {base,target} 嵌套对（后端无严重度字段）；
// summary 只有 added/removed/changed/licenseChanged，无组件总数。
// 列表与 SBOM 中心同口径：useActiveCustomer 传 customerId（租户隔离）。
const SBOMS = [
  { id: 1, project: 'spring-boot-app', version: 'v1.2.0', format: 'CycloneDX', components: 156, level: 'medium' },
  { id: 2, project: 'spring-boot-app', version: 'v1.2.1', format: 'CycloneDX', components: 157, level: 'low' },
]

const COMPARE = {
  base: '1',
  target: '2',
  added: [{ name: 'tar-stream', version: '2.0.0', purl: 'pkg:npm/tar-stream@2.0.0', licenses: ['MIT'] }],
  removed: [{ name: 'request', version: '2.88.2', purl: 'pkg:npm/request@2.88.2', licenses: ['Apache-2.0'] }],
  changed: [{ base: { name: 'lodash', version: '4.17.20' }, target: { name: 'lodash', version: '4.17.21' } }],
  license_changed: [{ base: { name: 'some-package', version: '9.9.9', licenses: ['GPL-3.0'] }, target: { name: 'some-package', version: '9.9.9', licenses: ['MIT'] } }],
  summary: { added: 1, removed: 1, changed: 1, licenseChanged: 1 },
}

function renderPage(a, b) {
  const entry = a && b ? `/sbom/compare/${a}/${b}` : '/sbom/compare'
  return render(
    <MemoryRouter initialEntries={[entry]}>
      <Routes>
        <Route path="/sbom/compare" element={<SBOMCompare />} />
        <Route path="/sbom/compare/:a/:b" element={<SBOMCompare />} />
      </Routes>
    </MemoryRouter>,
  )
}

describe('SBOM 对比 · 接真数据', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    hook.mockReturnValue('')
    fetchSbomProjects.mockResolvedValue(SBOMS)
    compareSbom.mockResolvedValue(COMPARE)
  })

  it('路由参数预选 base/target，summary 数字与 added 行渲染真实键', async () => {
    renderPage('1', '2')

    await waitFor(() => expect(compareSbom).toHaveBeenCalledWith('1', '2'))
    expect(await screen.findByText('+1')).toBeVisible()
    expect(screen.getByText('-1')).toBeVisible()
    // 版本变化与许可变化计数都来自 summary.changed / summary.licenseChanged（值为 1）
    expect(screen.getAllByText('1', { selector: '.MuiTypography-h4' })).toHaveLength(2)
    expect(await screen.findByText('tar-stream@2.0.0')).toBeVisible()
    expect(screen.getByText('PURL: pkg:npm/tar-stream@2.0.0 | License: MIT')).toBeVisible()
  })

  it('removed 行渲染 purl 与 licenses 数组', async () => {
    renderPage('1', '2')

    expect(await screen.findByText('request@2.88.2')).toBeVisible()
    expect(screen.getByText('PURL: pkg:npm/request@2.88.2 | License: Apache-2.0')).toBeVisible()
  })

  it('changed 行渲染 base.version → target.version（后端无严重度字段，不渲染徽标）', async () => {
    renderPage('1', '2')

    expect(await screen.findByText('lodash')).toBeVisible()
    expect(screen.getByText('4.17.20')).toBeVisible()
    expect(screen.getByText('4.17.21')).toBeVisible()
    expect(screen.queryByText('补丁')).toBeNull()
    expect(screen.queryByText('次要')).toBeNull()
    expect(screen.queryByText('主要')).toBeNull()
  })

  it('licenseChanged 行渲染 base→target 许可证，且旧 mock 的组件总数 Chip 删除', async () => {
    renderPage('1', '2')

    expect(await screen.findByText('some-package')).toBeVisible()
    expect(screen.getByText('GPL-3.0')).toBeVisible()
    expect(screen.getByText('MIT')).toBeVisible()
    expect(screen.queryByText('组件总数:')).toBeNull()
  })

  it('无路由参数时不发 compare 请求，提示先选择', async () => {
    renderPage()

    await waitFor(() => expect(fetchSbomProjects).toHaveBeenCalledTimes(1))
    expect(compareSbom).not.toHaveBeenCalled()
    expect(screen.getByText('请选择基准与目标后对比')).toBeVisible()
  })

  it('页面内手动选择 base/target 后按 String(id) 发起 compare', async () => {
    renderPage()

    fireEvent.mouseDown(screen.getByRole('combobox', { name: '基准版本 (Base)' }))
    fireEvent.click(await screen.findByText('spring-boot-app @ v1.2.0（156 组件）'))
    fireEvent.mouseDown(screen.getByRole('combobox', { name: '对比版本 (Target)' }))
    fireEvent.click(await screen.findByText('spring-boot-app @ v1.2.1（157 组件）'))

    await waitFor(() => expect(compareSbom).toHaveBeenCalledWith('1', '2'))
  })

  it('SBOM 列表按激活客户过滤（租户隔离，与 SBOM 中心同口径）', async () => {
    hook.mockReturnValue('42')
    renderPage('1', '2')

    await waitFor(() => expect(fetchSbomProjects).toHaveBeenCalledWith({ customerId: '42' }))
  })

  it('SBOM 列表加载失败时展示可读错误', async () => {
    fetchSbomProjects.mockRejectedValue(new Error('SBOM 列表加载失败'))
    renderPage()

    expect(await screen.findByText('SBOM 列表加载失败')).toBeVisible()
  })

  it('compare 请求失败时展示可读错误', async () => {
    compareSbom.mockRejectedValue(new Error('上游超时'))
    renderPage('1', '2')

    expect(await screen.findByText('对比失败：上游超时')).toBeVisible()
  })
})
