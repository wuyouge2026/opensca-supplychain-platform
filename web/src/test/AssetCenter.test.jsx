import React from 'react'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import AssetCenter, { summarizeLicenses } from '../pages/AssetCenter'
import {
  deleteAsset,
  fetchAssets,
  fetchCurrentUser,
  fetchProjects,
  updateAsset,
  upsertAsset,
} from '../api/client'

vi.mock('../api/client', () => ({
  getActiveCustomerId: () => '',
  setActiveCustomerId: vi.fn(),
  ACTIVE_CUSTOMER_EVENT: 'activecustomerchanged',
  ACTIVE_CUSTOMER_KEY: 'activeCustomerId',
  fetchAssets: vi.fn(),
  fetchProjects: vi.fn(),
  fetchCurrentUser: vi.fn(),
  upsertAsset: vi.fn(),
  updateAsset: vi.fn(),
  deleteAsset: vi.fn(),
}))

// 资产中心两个按钮原本都是死按钮：导出 CSV（前端生成）、许可证分析（现场统计）。

const ASSETS = [
  { id: 1, projectId: 50, name: 'lodash', version: '4.17.21', ecosystem: 'npm', purl: 'pkg:npm/lodash@4.17.21', vulns: 5, critical: 2, score: 92, license: 'MIT', assetType: 'COMPONENT', criticality: 'CRITICAL', owner: '张三' },
  { id: 2, projectId: 50, name: 'log4j-core', version: '2.14.1', ecosystem: 'Java', vulns: 8, critical: 4, score: 95, license: 'Apache 2.0', assetType: 'SYSTEM', criticality: 'HIGH', owner: '李四' },
  { id: 3, projectId: 50, name: 'x', version: '1.0.0', ecosystem: 'npm', vulns: 1, critical: 0, score: 10, license: 'MIT', assetType: 'APPLICATION', criticality: 'LOW', owner: '赵六' },
]

const PROJECTS = [{ id: 50, name: 'OpenSCA 平台自身（自评）' }]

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
    fetchProjects.mockResolvedValue(PROJECTS)
    fetchCurrentUser.mockResolvedValue({ permissions: ['asset:edit'] })
    upsertAsset.mockResolvedValue({ id: 9 })
    updateAsset.mockResolvedValue({ id: 1 })
    deleteAsset.mockResolvedValue(undefined)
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

  it('列表渲染类型/关键度/负责人的中文标签', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByText('lodash')).toBeTruthy())

    expect(screen.getByText('组件')).toBeTruthy()
    expect(screen.getByText('信息系统')).toBeTruthy()
    expect(screen.getByText('应用')).toBeTruthy()
    expect(screen.getByText('严重')).toBeTruthy()
    expect(screen.getByText('高')).toBeTruthy()
    expect(screen.getByText('低')).toBeTruthy()
    expect(screen.getByText('张三')).toBeTruthy()
    expect(screen.getByText('李四')).toBeTruthy()
    expect(screen.getByText('赵六')).toBeTruthy()
  })

  it('列表覆盖全部枚举中文标签（服务/其他/中）', async () => {
    fetchAssets.mockResolvedValue([
      { id: 11, projectId: 50, name: 'svc', version: '1', ecosystem: 'npm', assetType: 'SERVICE', criticality: 'MEDIUM', owner: '钱七', vulns: 0, critical: 0, score: 0, license: 'MIT' },
      { id: 12, projectId: 50, name: 'oth', version: '1', ecosystem: 'npm', assetType: 'OTHER', criticality: 'LOW', owner: '', vulns: 0, critical: 0, score: 0, license: 'MIT' },
    ])

    renderPage()
    await waitFor(() => expect(screen.getByText('svc')).toBeTruthy())

    expect(screen.getByText('服务')).toBeTruthy()
    expect(screen.getByText('其他')).toBeTruthy()
    expect(screen.getByText('中')).toBeTruthy()
    expect(screen.getByText('钱七')).toBeTruthy()
  })

  it('未知枚举值原样渲染，不吞掉', async () => {
    fetchAssets.mockResolvedValue([
      { id: 13, projectId: 50, name: 'weird', version: '1', ecosystem: 'npm', assetType: 'WEAPON', criticality: 'EXTREME', owner: '孙八', vulns: 0, critical: 0, score: 0, license: 'MIT' },
    ])

    renderPage()
    await waitFor(() => expect(screen.getByText('weird')).toBeTruthy())

    expect(screen.getByText('WEAPON')).toBeTruthy()
    expect(screen.getByText('EXTREME')).toBeTruthy()
  })
})

describe('资产中心 · 建档（新建/编辑/删除）', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    fetchAssets.mockResolvedValue(ASSETS)
    fetchProjects.mockResolvedValue(PROJECTS)
    fetchCurrentUser.mockResolvedValue({ permissions: ['asset:edit'] })
    upsertAsset.mockResolvedValue({ id: 9 })
    updateAsset.mockResolvedValue({ id: 1 })
    deleteAsset.mockResolvedValue(undefined)
  })

  async function openCreate() {
    renderPage()
    await waitFor(() => expect(screen.getByText('lodash')).toBeTruthy())
    // fail-closed 的权限门加载完成后，建档入口才会出现
    fireEvent.click(await screen.findByLabelText('asset-create-open'))
  }

  it('新建资产：POST payload 与后端 UpsertAssetRequest 字段一致', async () => {
    await openCreate()

    fireEvent.mouseDown(screen.getByLabelText('所属项目'))
    fireEvent.click(await screen.findByRole('option', { name: /#50/ }))
    fireEvent.change(screen.getByLabelText(/资产名称/), { target: { value: 'left-pad' } })
    fireEvent.change(screen.getByLabelText('版本'), { target: { value: '1.3.0' } })
    fireEvent.change(screen.getByLabelText('生态'), { target: { value: 'npm' } })
    fireEvent.change(screen.getByLabelText('PURL'), { target: { value: 'pkg:npm/left-pad@1.3.0' } })
    fireEvent.change(screen.getByLabelText('许可证'), { target: { value: 'MIT' } })
    fireEvent.click(screen.getByLabelText('asset-form-submit'))

    await waitFor(() => expect(upsertAsset).toHaveBeenCalledWith({
      projectId: 50,
      name: 'left-pad',
      version: '1.3.0',
      ecosystem: 'npm',
      purl: 'pkg:npm/left-pad@1.3.0',
      license: 'MIT',
      assetType: 'COMPONENT',
      criticality: 'MEDIUM',
      owner: '',
    }))
    // 保存成功后重新拉列表，界面不靠内存里的假数据
    expect(fetchAssets).toHaveBeenCalledTimes(2)
  })

  it('新建资产：可填写类型/关键度/负责人并随 POST 提交', async () => {
    await openCreate()
    expect(screen.getByLabelText('资产类型').textContent).toContain('组件')
    expect(screen.getByLabelText('关键度').textContent).toContain('中')

    fireEvent.mouseDown(screen.getByLabelText('所属项目'))
    fireEvent.click(await screen.findByRole('option', { name: /#50/ }))
    fireEvent.change(screen.getByLabelText(/资产名称/), { target: { value: 'left-pad' } })
    fireEvent.mouseDown(screen.getByLabelText('资产类型'))
    fireEvent.click(await screen.findByRole('option', { name: '信息系统' }))
    fireEvent.mouseDown(screen.getByLabelText('关键度'))
    fireEvent.click(await screen.findByRole('option', { name: '高' }))
    fireEvent.change(screen.getByLabelText('负责人'), { target: { value: '张三' } })
    fireEvent.click(screen.getByLabelText('asset-form-submit'))

    await waitFor(() => expect(upsertAsset).toHaveBeenCalledWith({
      projectId: 50,
      name: 'left-pad',
      version: '',
      ecosystem: '',
      purl: '',
      license: '',
      assetType: 'SYSTEM',
      criticality: 'HIGH',
      owner: '张三',
    }))
  })

  it('编辑资产：预填当前值并按 id 调用 updateAsset', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByText('lodash')).toBeTruthy())

    fireEvent.click((await screen.findAllByLabelText('asset-edit'))[0])
    expect(screen.getByLabelText(/资产名称/).value).toBe('lodash')
    expect(screen.getByLabelText('版本').value).toBe('4.17.21')
    expect(screen.getByLabelText('资产类型').textContent).toContain('组件')
    expect(screen.getByLabelText('关键度').textContent).toContain('严重')
    expect(screen.getByLabelText('负责人').value).toBe('张三')

    fireEvent.change(screen.getByLabelText('版本'), { target: { value: '4.17.22' } })
    fireEvent.change(screen.getByLabelText('负责人'), { target: { value: '王五' } })
    fireEvent.click(screen.getByLabelText('asset-form-submit'))

    await waitFor(() => expect(updateAsset).toHaveBeenCalledWith(1, {
      projectId: 50,
      name: 'lodash',
      version: '4.17.22',
      ecosystem: 'npm',
      purl: 'pkg:npm/lodash@4.17.21',
      license: 'MIT',
      assetType: 'COMPONENT',
      criticality: 'CRITICAL',
      owner: '王五',
    }))
  })

  it('删除资产：确认后调用 deleteAsset 并刷新列表', async () => {
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true)
    renderPage()
    await waitFor(() => expect(screen.getByText('lodash')).toBeTruthy())

    fireEvent.click((await screen.findAllByLabelText('asset-delete'))[0])

    await waitFor(() => expect(deleteAsset).toHaveBeenCalledWith(1))
    expect(fetchAssets).toHaveBeenCalledTimes(2)
    confirmSpy.mockRestore()
  })

  it('取消删除确认时不发请求', async () => {
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(false)
    renderPage()
    await waitFor(() => expect(screen.getByText('lodash')).toBeTruthy())

    fireEvent.click((await screen.findAllByLabelText('asset-delete'))[0])

    expect(deleteAsset).not.toHaveBeenCalled()
    confirmSpy.mockRestore()
  })

  it('无 asset:edit 权限时不渲染建档入口（fail-closed）', async () => {
    fetchCurrentUser.mockResolvedValue({ permissions: [] })
    renderPage()
    await waitFor(() => expect(screen.getByText('lodash')).toBeTruthy())
    await waitFor(() => expect(fetchCurrentUser).toHaveBeenCalled())

    expect(screen.queryByLabelText('asset-create-open')).toBeNull()
    expect(screen.queryByLabelText('asset-edit')).toBeNull()
    expect(screen.queryByLabelText('asset-delete')).toBeNull()
  })
})
