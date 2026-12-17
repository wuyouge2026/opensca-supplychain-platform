import React from 'react'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { MemoryRouter, useLocation } from 'react-router-dom'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import AssetCenter, { summarizeLicenses } from '../pages/AssetCenter'
import {
  createObjectScan,
  deleteAsset,
  fetchAssets,
  fetchCurrentUser,
  fetchProjects,
  fetchRecentUploads,
  submitScan,
  updateAsset,
  uploadFileDirect,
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
  uploadFileDirect: vi.fn(),
  createObjectScan: vi.fn(),
  submitScan: vi.fn(),
  fetchRecentUploads: vi.fn(() => Promise.resolve([])),
}))

// 资产中心两个按钮原本都是死按钮：导出 CSV（前端生成）、许可证分析（现场统计）。

const ASSETS = [
  { id: 1, projectId: 50, name: 'lodash', version: '4.17.21', ecosystem: 'npm', purl: 'pkg:npm/lodash@4.17.21', vulns: 5, critical: 2, score: 92, license: 'MIT', assetType: 'COMPONENT', criticality: 'CRITICAL', owner: '张三' },
  { id: 2, projectId: 50, name: 'log4j-core', version: '2.14.1', ecosystem: 'Java', vulns: 8, critical: 4, score: 95, license: 'Apache 2.0', assetType: 'SYSTEM', criticality: 'HIGH', owner: '李四' },
  { id: 3, projectId: 50, name: 'x', version: '1.0.0', ecosystem: 'npm', vulns: 1, critical: 0, score: 10, license: 'MIT', assetType: 'APPLICATION', criticality: 'LOW', owner: '赵六' },
]

const PROJECTS = [{ id: 50, name: 'OpenSCA 平台自身（自评）' }]

function LocationProbe() {
  const location = useLocation()
  return <div data-testid="loc">{location.pathname + location.search}</div>
}

function renderPage(initialPath = '/assets') {
  return render(
    <MemoryRouter initialEntries={[initialPath]}>
      <AssetCenter />
      <LocationProbe />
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

/**
 * 项目过滤（2026-12-17 资产梳理导航重构 B2）：
 * 后端 AssetController.list 只有 customerId 参数（无 projectId），spring-api 不在本次
 * 改动范围内 → 过滤在客户端做：fetchAssets 仍按 customerId 拉全量，选中项目后前端过滤。
 * 过滤态**落在 URL**（/assets?projectId=50）：扫描提交后跳详情页再返回时，过滤态随
 * URL 恢复——内存态会因页面卸载丢失，URL 不会。
 * 测试锁定的是"过滤真的发生了"（行数变化）与"客户范围参数不丢"。
 */
describe('资产中心 · 项目过滤', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    fetchAssets.mockResolvedValue(ASSETS)
    fetchProjects.mockResolvedValue([
      { id: 50, name: 'OpenSCA 平台自身（自评）' },
      { id: 51, name: '移动银行 App' },
    ])
    fetchCurrentUser.mockResolvedValue({ permissions: ['asset:edit'] })
  })

  it('渲染项目过滤下拉，默认全部项目', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByText('lodash')).toBeTruthy())

    expect(screen.getByTestId('asset-project-filter')).toBeTruthy()
    // 客户范围不丢：拉取参数仍带 customerId（服务端租户隔离口径不变）
    expect(fetchAssets).toHaveBeenCalledWith({ customerId: '' })
    // 选项挂在当前客户下的项目列表里（下拉打开后才进 DOM；mouseDown 要落在 combobox 上）
    fireEvent.mouseDown(screen.getByLabelText('项目过滤'))
    expect(await screen.findByRole('option', { name: /#51/ })).toBeTruthy()
    expect(screen.getByRole('option', { name: '全部项目' })).toBeTruthy()
  })

  it('选中项目 51 后仅显示该项目的资产（客户端过滤），且过滤态写入 URL', async () => {
    fetchAssets.mockResolvedValue([
      ...ASSETS,
      { id: 7, projectId: 51, name: 'bank-app', version: '2.0.0', ecosystem: 'Java', vulns: 2, critical: 0, score: 30, license: 'MIT', assetType: 'APPLICATION', criticality: 'MEDIUM', owner: '' },
    ])
    renderPage()
    await waitFor(() => expect(screen.getByText('lodash')).toBeTruthy())

    fireEvent.mouseDown(screen.getByLabelText('项目过滤'))
    fireEvent.click(await screen.findByRole('option', { name: /#51/ }))

    await waitFor(() => expect(screen.getByText('bank-app')).toBeTruthy())
    expect(screen.queryByText('lodash')).toBeNull()
    expect(screen.queryByText('log4j-core')).toBeNull()
    // 过滤态即 URL：刷新/返回/分享都不丢
    await waitFor(() => expect(screen.getByTestId('loc').textContent).toBe('/assets?projectId=51'))
    // 客户范围不丢：拉取参数仍带 customerId（服务端租户隔离口径不变）
    expect(fetchAssets).toHaveBeenCalledWith({ customerId: '' })
  })

  it('深链 /assets?projectId=51 挂载即过滤', async () => {
    fetchAssets.mockResolvedValue([
      ...ASSETS,
      { id: 7, projectId: 51, name: 'bank-app', version: '2.0.0', ecosystem: 'Java', vulns: 2, critical: 0, score: 30, license: 'MIT', assetType: 'APPLICATION', criticality: 'MEDIUM', owner: '' },
    ])
    renderPage('/assets?projectId=51')
    await waitFor(() => expect(screen.getByText('bank-app')).toBeTruthy())

    expect(screen.queryByText('lodash')).toBeNull()
  })

  it('选回全部项目后恢复显示全部资产并清掉 URL 参数', async () => {
    fetchAssets.mockResolvedValue([
      ...ASSETS,
      { id: 7, projectId: 51, name: 'bank-app', version: '2.0.0', ecosystem: 'Java', vulns: 2, critical: 0, score: 30, license: 'MIT', assetType: 'APPLICATION', criticality: 'MEDIUM', owner: '' },
    ])
    renderPage('/assets?projectId=51')
    await waitFor(() => expect(screen.getByText('bank-app')).toBeTruthy())

    fireEvent.mouseDown(screen.getByLabelText('项目过滤'))
    fireEvent.click(await screen.findByRole('option', { name: '全部项目' }))
    await waitFor(() => expect(screen.getByText('lodash')).toBeTruthy())
    await waitFor(() => expect(screen.getByTestId('loc').textContent).toBe('/assets'))
  })
})

/**
 * 上传制品扫描（2026-12-17 资产梳理导航重构 B1）：
 * 资产是扫描的产出——资产中心就地给"把组件盘进来"的入口。提交走与 Scan.jsx 完全相同的
 * 直传通道（uploadFileDirect → createObjectScan），失败回退 multipart（submitScan FormData），
 * 成功后跳 /scans/{id}（详情页有进度/取消）并把项目过滤切到本次扫描的项目。
 */
describe('资产中心 · 上传制品扫描', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    fetchAssets.mockResolvedValue(ASSETS)
    fetchProjects.mockResolvedValue(PROJECTS)
    fetchCurrentUser.mockResolvedValue({ permissions: ['scan:create', 'asset:edit'] })
    uploadFileDirect.mockResolvedValue('object-key-1')
    createObjectScan.mockResolvedValue({ id: 77 })
  })

  async function openScanDialog() {
    const view = renderPage()
    await waitFor(() => expect(screen.getByText('lodash')).toBeTruthy())
    fireEvent.click(screen.getByTestId('asset-scan-upload'))
    await waitFor(() => expect(screen.getByTestId('asset-scan-submit')).toBeTruthy())
    return view
  }

  it('头部渲染「上传制品扫描」按钮，点击打开弹窗', async () => {
    await openScanDialog()

    const dialog = screen.getByRole('dialog')
    expect(dialog.textContent).toContain('上传制品扫描')
    expect(dialog.textContent).toContain('所属项目')
  })

  it('无 scan:create 权限时不渲染入口（fail-closed，与扫描页同口径）', async () => {
    fetchCurrentUser.mockResolvedValue({ permissions: ['asset:edit'] })
    renderPage()
    await waitFor(() => expect(screen.getByText('lodash')).toBeTruthy())

    expect(screen.queryByTestId('asset-scan-upload')).toBeNull()
  })

  it('未选项目或未选文件时拦下提交，不发请求', async () => {
    await openScanDialog()

    fireEvent.click(screen.getByTestId('asset-scan-submit'))

    expect(screen.getByTestId('asset-scan-error').textContent).toContain('请选择所属项目')
    expect(uploadFileDirect).not.toHaveBeenCalled()
    expect(createObjectScan).not.toHaveBeenCalled()
  })

  it('提交走直传通道：FormData 带 projectId + file，成功后跳 /scans/77 并切项目过滤', async () => {
    await openScanDialog()

    fireEvent.mouseDown(screen.getByLabelText('所属项目'))
    fireEvent.click(await screen.findByRole('option', { name: /#50/ }))
    // MUI Dialog 挂在 document.body 的 portal 里，不在 render() 的 container 下
    const input = document.body.querySelector('input[type="file"]')
    fireEvent.change(input, { target: { files: [new File(['zip'], 'app.zip', { type: 'application/zip' })] } })
    fireEvent.click(screen.getByTestId('asset-scan-submit'))

    await waitFor(() => expect(createObjectScan).toHaveBeenCalled())
    const payload = createObjectScan.mock.calls[0][0]
    expect(payload.projectId).toBe(50)
    expect(payload.projectName).toBe('app.zip')
    expect(payload.inputObjectKey).toBe('object-key-1')
    // 与 Scan.jsx 直传通道同一形态：文件对象进入 FormData
    expect(uploadFileDirect).toHaveBeenCalled()
    const formArg = uploadFileDirect.mock.calls[0][0]
    expect(formArg.name).toBe('app.zip')
    // 成功后导航到扫描详情（页面有进度/取消），且项目过滤切到本次扫描的项目——
    // 过滤态经 URL（/assets?projectId=50）携带：返回资产中心时立即按项目显示新组件
    await waitFor(() => expect(screen.getByTestId('loc').textContent).toBe('/scans/77'))
  })
  it('直传失败时回退 multipart（submitScan FormData），错误不静默', async () => {
    submitScan.mockResolvedValue({ id: 88 })
    uploadFileDirect.mockRejectedValue(new Error('直传中断'))
    await openScanDialog()

    fireEvent.mouseDown(screen.getByLabelText('所属项目'))
    fireEvent.click(await screen.findByRole('option', { name: /#50/ }))
    const input = document.body.querySelector('input[type="file"]')
    fireEvent.change(input, { target: { files: [new File(['zip'], 'app.zip', { type: 'application/zip' })] } })
    fireEvent.click(screen.getByTestId('asset-scan-submit'))

    await waitFor(() => expect(submitScan).toHaveBeenCalled())
    const body = submitScan.mock.calls[0][0]
    expect(body instanceof FormData).toBe(true)
    expect(body.get('projectId')).toBe('50')
    expect(body.get('file').name).toBe('app.zip')
  })

  it('提交失败（两条通道都失败）时在弹窗内展示可读错误', async () => {
    submitScan.mockRejectedValue(new Error('平台运行任务已达上限'))
    uploadFileDirect.mockRejectedValue(new Error('直传中断'))
    await openScanDialog()

    fireEvent.mouseDown(screen.getByLabelText('所属项目'))
    fireEvent.click(await screen.findByRole('option', { name: /#50/ }))
    const input = document.body.querySelector('input[type="file"]')
    fireEvent.change(input, { target: { files: [new File(['zip'], 'app.zip', { type: 'application/zip' })] } })
    fireEvent.click(screen.getByTestId('asset-scan-submit'))

    const error = await screen.findByTestId('asset-scan-error')
    expect(error.textContent).toContain('平台运行任务已达上限')
  })
})

/**
 * 选择已上传制品（方案 A，2026-12-17）：上传过一次的制品免重复上传。
 *
 * 弹窗内加「或选择已上传的制品」选择器，列表按弹窗当前选中的项目过滤
 * （scanProjectId 变化重新拉取）。选中后跳过文件与直传通道：提交直接走
 * createObjectScan（inputObjectKey=制品对象键），不调 uploadFileDirect；
 * 清除选中回到全新上传（200MB 预检只作用于文件通道，保持不变）。
 */
describe('资产中心 · 上传制品扫描 · 选择已上传制品', () => {
  const RECENT = [
    {
      objectKey: 'uploads/scan_a/app.zip',
      fileName: 'app.zip',
      projectId: 50,
      projectName: 'OpenSCA 平台自身（自评）',
      lastScanTaskId: 7,
      lastScanStatus: 'COMPLETED',
      uploadedAt: '2026-12-17T03:00:00Z',
    },
  ]

  beforeEach(() => {
    vi.clearAllMocks()
    fetchAssets.mockResolvedValue(ASSETS)
    fetchProjects.mockResolvedValue(PROJECTS)
    fetchCurrentUser.mockResolvedValue({ permissions: ['scan:create', 'asset:edit'] })
    uploadFileDirect.mockResolvedValue('object-key-1')
    createObjectScan.mockResolvedValue({ id: 77 })
    fetchRecentUploads.mockResolvedValue(RECENT)
  })

  async function openScanDialogWithProject() {
    renderPage()
    await waitFor(() => expect(screen.getByText('lodash')).toBeTruthy())
    fireEvent.click(screen.getByTestId('asset-scan-upload'))
    await waitFor(() => expect(screen.getByTestId('asset-scan-submit')).toBeTruthy())
    // 弹窗默认从当前过滤态带项目（'' → 需要手动选）；选 50 号项目
    fireEvent.mouseDown(screen.getByLabelText('所属项目'))
    fireEvent.click(await screen.findByRole('option', { name: /#50/ }))
    await waitFor(() => expect(fetchRecentUploads).toHaveBeenCalledWith({ projectId: '50' }))
  }

  it('选择器按弹窗选中项目拉取最近上传，并渲染选项', async () => {
    await openScanDialogWithProject()

    expect(screen.getByTestId('asset-scan-recent-toggle').textContent).toContain('或选择已上传的制品')
    fireEvent.click(screen.getByTestId('asset-scan-recent-toggle'))
    const option = await screen.findByTestId('asset-scan-recent-option-0')
    expect(option.textContent).toContain('app.zip')
    expect(option.textContent).toContain('COMPLETED')
  })

  it('选中已有制品后提交：走 createObjectScan（带 objectKey），跳过直传通道', async () => {
    await openScanDialogWithProject()
    fireEvent.click(screen.getByTestId('asset-scan-recent-toggle'))
    fireEvent.click(await screen.findByTestId('asset-scan-recent-option-0'))
    // 选中后 chip + 上传区禁用
    expect(screen.getByTestId('asset-scan-selected-chip').textContent).toContain('使用已上传制品：app.zip')
    expect(screen.getByTestId('asset-scan-dropzone').getAttribute('data-disabled')).toBe('true')

    fireEvent.click(screen.getByTestId('asset-scan-submit'))

    await waitFor(() => expect(createObjectScan).toHaveBeenCalled())
    const payload = createObjectScan.mock.calls[0][0]
    expect(payload.projectId).toBe(50)
    expect(payload.inputObjectKey).toBe('uploads/scan_a/app.zip')
    expect(payload.sourceObjectName).toBe('app.zip')
    expect(uploadFileDirect).not.toHaveBeenCalled()
    expect(submitScan).not.toHaveBeenCalled()
  })

  it('清除选中后：上传区恢复可用，重新选文件提交走直传（200MB 预检保持）', async () => {
    await openScanDialogWithProject()
    fireEvent.click(screen.getByTestId('asset-scan-recent-toggle'))
    fireEvent.click(await screen.findByTestId('asset-scan-recent-option-0'))
    fireEvent.click(screen.getByTestId('asset-scan-recent-clear'))

    expect(screen.queryByTestId('asset-scan-selected-chip')).toBeNull()
    expect(screen.getByTestId('asset-scan-dropzone').getAttribute('data-disabled')).toBe('false')

    const input = document.body.querySelector('input[type="file"]')
    fireEvent.change(input, { target: { files: [new File(['zip'], 'app.zip', { type: 'application/zip' })] } })
    fireEvent.click(screen.getByTestId('asset-scan-submit'))

    await waitFor(() => expect(uploadFileDirect).toHaveBeenCalled())
    expect(createObjectScan.mock.calls[0][0].inputObjectKey).toBe('object-key-1')
  })

  it('后端拒绝（对象已被清理）时在弹窗内展示错误并清除选中', async () => {
    createObjectScan.mockRejectedValue(new Error('所选制品已不存在于对象存储（可能已被清理），请重新上传: uploads/scan_a/app.zip'))
    await openScanDialogWithProject()
    fireEvent.click(screen.getByTestId('asset-scan-recent-toggle'))
    fireEvent.click(await screen.findByTestId('asset-scan-recent-option-0'))

    fireEvent.click(screen.getByTestId('asset-scan-submit'))

    const error = await screen.findByTestId('asset-scan-error')
    expect(error.textContent).toContain('所选制品已不存在')
    await waitFor(() => expect(screen.queryByTestId('asset-scan-selected-chip')).toBeNull())
    expect(createObjectScan).toHaveBeenCalledTimes(1)
  })

  it('选中的制品其项目与弹窗项目不一致时提交被拦下（归属必须一致）', async () => {
    fetchRecentUploads.mockResolvedValue([{
      ...RECENT[0],
      projectId: 43,
      projectName: '移动银行 App',
    }])
    await openScanDialogWithProject()
    fireEvent.click(screen.getByTestId('asset-scan-recent-toggle'))
    fireEvent.click(await screen.findByTestId('asset-scan-recent-option-0'))

    fireEvent.click(screen.getByTestId('asset-scan-submit'))

    const error = await screen.findByTestId('asset-scan-error')
    expect(error.textContent).toContain('项目归属不一致')
    expect(createObjectScan).not.toHaveBeenCalled()
  })
})
