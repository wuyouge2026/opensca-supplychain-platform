import React from 'react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * 检查表模块三个新页面的渲染冒烟测试。
 *
 * 目的：**在没有浏览器的环境里，盖住"白屏 / 关键元素没渲染出来"这类失败**。
 * 它不能替代视觉验收（排版、密度、配色看不到），但能证明：
 * 组件能挂载、数据接得上、关键区块与按钮真的出现在 DOM 里。
 *
 * 数据全部来自 mock，不依赖后端。
 */
const api = {
  fetchChecklistAssessments: vi.fn(),
  createChecklistAssessment: vi.fn(),
  fetchChecklistTemplates: vi.fn(),
  fetchProjects: vi.fn(),
  fetchChecklistAssessment: vi.fn(),
  autofillChecklistAssessment: vi.fn(),
  fetchScanTasks: vi.fn(),
  bindChecklistScan: vi.fn(),
  fetchChecklistResponses: vi.fn(),
  saveChecklistResponse: vi.fn(),
  saveChecklistResponsesBatch: vi.fn(),
  fetchChecklistSummary: vi.fn(),
  fetchChecklistMissingMaterials: vi.fn(),
  fetchChecklistReportBlocks: vi.fn(),
  saveChecklistReportBlocks: vi.fn(),
  recomputeChecklistSummary: vi.fn(),
  generateChecklistReport: vi.fn(),
  downloadChecklistReport: vi.fn(),
  deleteChecklistAssessment: vi.fn(),
  previewChecklistTemplate: vi.fn(),
  commitChecklistTemplate: vi.fn(),
  releaseChecklistVersion: vi.fn(),
  // usePermissions 经 /auth/me 判定 checklist:manage：默认授予（写按钮可用），
  // 无权限用例单独覆盖
  fetchCurrentUser: vi.fn(),
}

vi.mock('../api/client', () => api)

const AssessmentCenter = (await import('./AssessmentCenter')).default
const { default: AssessmentDetail, completedProjectScans } = await import('./AssessmentDetail')
const ChecklistTemplateCenter = (await import('./ChecklistTemplateCenter')).default

const ASSESSMENT = {
  assessmentId: 7,
  projectId: 50,
  templateVersionId: 9,
  templateVersionNo: 1,
  name: 'OpenSCA 平台自评',
  assessorOrg: '本平台',
  status: 'DRAFT',
  scans: [{ scanTaskId: 38, isPrimary: true, status: 'COMPLETED' }],
}

const ROW = {
  itemNo: 'C2-1',
  sortOrder: 91,
  category: 'TECHNICAL',
  isKey: false,
  autoRuleCode: 'R1',
  content: '是否对涉及的第三方组件开展安全风险评估和漏洞扫描',
  verdict: 'CONFORM',
  situationNote: '',
  responder: '',
  machineVerdict: 'NON_CONFORM',
  machineRuleCode: 'R1',
  machineReason: '实测 51/53 条为中危及以上',
  effectiveVerdict: 'NON_CONFORM',
  conflict: true,
  conflictType: 'MACHINE_STRICTER',
  score: 0,
}

beforeEach(() => {
  Object.values(api).forEach((fn) => fn.mockReset())
  api.fetchCurrentUser.mockResolvedValue({
    username: 'admin',
    roles: ['ADMIN'],
    permissions: ['checklist:manage'],
  })
  api.fetchProjects.mockResolvedValue([{ id: 50, name: 'OpenSCA 平台自身（自评）' }])
  api.fetchChecklistTemplates.mockResolvedValue([
    { templateId: 9, code: 'SUPPLY-CHAIN-CHECKLIST', name: '供应链安全检查表',
      domainLabel: '', status: 'ACTIVE',
      latestVersion: { versionId: 9, versionNo: 1, status: 'RELEASED', itemCount: 105, releasedBy: 'admin' } },
  ])
  api.fetchChecklistAssessments.mockResolvedValue([
    { assessmentId: 7, projectId: 50, projectName: 'OpenSCA 平台自身（自评）', templateVersionId: 9,
      templateVersionNo: 1,
      name: 'OpenSCA 平台自评', assessorOrg: '本平台', status: 'DRAFT',
      progress: { assessed: 105, total: 105 }, conflictCount: 1 },
  ])
  api.fetchChecklistAssessment.mockResolvedValue(ASSESSMENT)
  api.fetchScanTasks.mockResolvedValue([])
  api.bindChecklistScan.mockResolvedValue({ assessmentId: 7, scanTaskId: 38, isPrimary: true })
  api.fetchChecklistResponses.mockResolvedValue([ROW])
  api.fetchChecklistMissingMaterials.mockResolvedValue([])
  api.fetchChecklistReportBlocks.mockResolvedValue({})
  api.saveChecklistReportBlocks.mockResolvedValue({})
})

describe('作业中心', () => {
  it('渲染作业行、进度与冲突数，并提供新建入口', async () => {
    render(<MemoryRouter><AssessmentCenter /></MemoryRouter>)
    expect(await screen.findByText('检查表评估作业')).toBeTruthy()
    expect(await screen.findByText('OpenSCA 平台自评')).toBeTruthy()
    expect(screen.getByText(/已判定 105\/105 项/)).toBeTruthy()
    expect(screen.getByText('新建作业')).toBeTruthy()
    // 模板版本列显示版本号 vN（后端给 templateVersionNo），而不是裸版本 ID
    expect(screen.getAllByText('v1').length).toBeGreaterThan(0)
  })
})

describe('作业详情', () => {
  it('渲染作业头、绑定扫描、自动回填按钮与填写表', async () => {
    render(<MemoryRouter initialEntries={['/checklist/assessments/7']}><AssessmentDetail /></MemoryRouter>)
    expect(await screen.findByText('#38 · COMPLETED · 主扫描')).toBeTruthy()
    expect(screen.getByText('模板版本 v1')).toBeTruthy()
    expect(screen.getByRole('button', { name: /执行自动回填/ })).toBeTruthy()
    // 填写表：条款号 + 冲突高亮 + 生效判定
    expect(await screen.findByText('C2-1')).toBeTruthy()
    expect(screen.getAllByText('冲突').length).toBeGreaterThan(0)
    expect(screen.getByText(/留空 = 未评估/)).toBeTruthy()
  })

  it('未合成时给出友好提示而不是报错', async () => {
    api.fetchChecklistSummary.mockRejectedValue({ response: { data: { message: '尚未合成：请先调用 POST /summary:recompute' } } })
    render(<MemoryRouter initialEntries={['/checklist/assessments/7']}><AssessmentDetail /></MemoryRouter>)
    expect(await screen.findByText(/还没有合成快照/)).toBeTruthy()
  })

  it('缺章节数据时把"缺哪些根键"当成待补齐清单展示', async () => {
    api.fetchChecklistSummary.mockRejectedValue({ response: { data: { message: '尚未合成：请先调用 POST /summary:recompute' } } })
    api.generateChecklistReport.mockRejectedValue({
      response: { data: { message: '报告渲染被拒绝（400 BAD_REQUEST）：报告渲染未通过：缺少根键: standards；缺少根键: products' } },
    })
    render(<MemoryRouter initialEntries={['/checklist/assessments/7']}><AssessmentDetail /></MemoryRouter>)
    const button = await screen.findByRole('button', { name: /生成报告/ })
    button.click()
    await waitFor(() => expect(screen.getByText(/报告还缺这些章节数据/)).toBeTruthy())
    expect(screen.getByText('standards')).toBeTruthy()
    expect(screen.getByText('products')).toBeTruthy()
  })
})

describe('作业详情 · 关联扫描任务（技术事实基准）', () => {
  const TASKS = [
    { id: 38, projectId: 50, projectName: 'p50', status: 'COMPLETED' },
    { id: 39, projectId: 50, projectName: 'p50', status: 'RUNNING' },
    { id: 40, projectId: 99, projectName: 'p99', status: 'COMPLETED' },
  ]

  /** 走进真实路由，拿到 :assessmentId 参数（直接渲染组件时 useParams 为空对象）。 */
  function renderDetail() {
    return render(
      <MemoryRouter initialEntries={['/checklist/assessments/7']}>
        <Routes>
          <Route path="/checklist/assessments/:assessmentId" element={<AssessmentDetail />} />
        </Routes>
      </MemoryRouter>,
    )
  }

  it('completedProjectScans_只保留同项目且 COMPLETED 的扫描', () => {
    expect(completedProjectScans(TASKS, 50).map((task) => task.id)).toEqual([38])
    expect(completedProjectScans(TASKS, null)).toEqual([])
    expect(completedProjectScans(undefined, 50)).toEqual([])
  })

  it('选择器只提供本项目 COMPLETED 扫描；绑定调用 bindChecklistScan(id, scanTaskId, isPrimary)', async () => {
    api.fetchChecklistAssessment.mockResolvedValue({ ...ASSESSMENT, scans: [] })
    api.fetchScanTasks.mockResolvedValue(TASKS)
    renderDetail()

    // 打开选择器：RUNNING 任务与他人项目任务都不得出现在选项里
    fireEvent.mouseDown(await screen.findByLabelText('选择本项目已完成扫描'))
    expect(await screen.findByRole('option', { name: /#38/ })).toBeTruthy()
    expect(screen.queryByRole('option', { name: /#39/ })).toBeNull()
    expect(screen.queryByRole('option', { name: /#40/ })).toBeNull()

    fireEvent.click(screen.getByRole('option', { name: /#38/ }))
    fireEvent.click(screen.getByRole('button', { name: '绑定' }))

    // assessmentId 来自路由参数（字符串），与页面其它 checklist 调用一致
    await waitFor(() => expect(api.bindChecklistScan).toHaveBeenCalledWith('7', 38, true))
    // 绑定后重新拉作业详情，canGenerate 才会从 false 翻成 true
    expect(api.fetchChecklistAssessment.mock.calls.length).toBeGreaterThanOrEqual(2)
  })

  it('取消“设为主扫描”后按 isPrimary=false 绑定', async () => {
    api.fetchChecklistAssessment.mockResolvedValue({ ...ASSESSMENT, scans: [] })
    api.fetchScanTasks.mockResolvedValue(TASKS)
    renderDetail()

    fireEvent.mouseDown(await screen.findByLabelText('选择本项目已完成扫描'))
    fireEvent.click(await screen.findByRole('option', { name: /#38/ }))
    fireEvent.click(screen.getByRole('checkbox', { name: '设为主扫描' }))
    fireEvent.click(screen.getByRole('button', { name: '绑定' }))

    await waitFor(() => expect(api.bindChecklistScan).toHaveBeenCalledWith('7', 38, false))
  })

  it('客户级作业（无 projectId）提示改用项目级作业，不请求项目扫描', async () => {
    api.fetchChecklistAssessment.mockResolvedValue({ ...ASSESSMENT, projectId: null, scans: [] })
    renderDetail()

    expect(await screen.findByText(/客户级作业暂无关联项目扫描/)).toBeTruthy()
    expect(screen.queryByRole('button', { name: '绑定' })).toBeNull()
    expect(api.fetchScanTasks).not.toHaveBeenCalled()
  })
})

describe('模板中心', () => {
  it('渲染三步流程与上传入口', async () => {
    render(<MemoryRouter><ChecklistTemplateCenter /></MemoryRouter>)
    expect(await screen.findByText('检查表模板中心')).toBeTruthy()
    expect(screen.getByText('上传检查表')).toBeTruthy()
    expect(screen.getByRole('button', { name: /选择检查表/ })).toBeTruthy()
  })

  it('列出已有模板的最新版本（版本号、条款数、版本状态）', async () => {
    render(<MemoryRouter><ChecklistTemplateCenter /></MemoryRouter>)
    // 版本号必须能直接看到：只给裸版本 ID 时“这是哪一版检查表”是答不出来的
    expect(await screen.findByText('已有模板与版本')).toBeTruthy()
    expect(await screen.findByText('v1（版本 #9）')).toBeTruthy()
    expect(screen.getByText('105 条')).toBeTruthy()
    expect(screen.getByText('RELEASED')).toBeTruthy()
    expect(screen.getByText('SUPPLY-CHAIN-CHECKLIST')).toBeTruthy()
  })
})


describe('报告页签：章节数据持久化与未绑扫描的拦截', () => {
  it('未绑定扫描时禁用“生成报告”并说明原因', async () => {
    api.fetchChecklistAssessment.mockResolvedValue({ ...ASSESSMENT, scans: [] })
    render(<MemoryRouter initialEntries={['/checklist/assessments/7']}><AssessmentDetail /></MemoryRouter>)
    const button = await screen.findByRole('button', { name: /生成报告/ })
    expect(button.disabled).toBe(true)
    expect(screen.getAllByText(/还没有绑定扫描任务/).length).toBeGreaterThan(0)
    // 禁用按钮必须自己说明下一步，而不是一个沉默的死按钮
    expect(screen.getByText('需先绑定扫描任务并重算快照')).toBeTruthy()
  })

  it('已保存的章节数据会铺进编辑框并标“已保存”', async () => {
    api.fetchChecklistReportBlocks.mockResolvedValue({
      standards: [{ no: '1', name: 'GB/T 43698—2024', version: '2024' }],
    })
    api.fetchChecklistSummary.mockRejectedValue({ response: { data: { message: '尚未合成：请先调用 POST /summary:recompute' } } })
    render(<MemoryRouter initialEntries={['/checklist/assessments/7']}><AssessmentDetail /></MemoryRouter>)
    expect(await screen.findByText(/已保存到作业/)).toBeTruthy()
    // 展开面板能看到读回来的内容
    screen.getByRole('button', { name: /填写章节数据/ }).click()
    expect(await screen.findByDisplayValue(/GB\/T 43698/)).toBeTruthy()
  })
})

// ── 2026-12-17 审计 P1：checklist:manage 前端 gating ──
// 后端 15 个写端点挂 checklist:manage，此前前端零 guard：无权限账号看得到全部写按钮，
// 点了 403。这里锁定「无 checklist:manage → 写按钮禁用/隐藏 + 说明；读取不受影响」。
describe('checklist:manage 权限 gating', () => {
  it('无 checklist:manage 时作业中心不渲染新建入口并说明原因', async () => {
    api.fetchCurrentUser.mockResolvedValue({ username: 'u', roles: ['USER'], permissions: [] })
    render(<MemoryRouter><AssessmentCenter /></MemoryRouter>)

    await waitFor(() => expect(screen.getByText(/没有「检查表管理」权限/)).toBeTruthy())
    expect(screen.queryByRole('button', { name: '新建作业' })).toBeNull()
    // 读取不受影响：作业行照常渲染
    expect(await screen.findByText('OpenSCA 平台自评')).toBeTruthy()
  })

  it('有 checklist:manage 时新建入口正常渲染（不误伤）', async () => {
    render(<MemoryRouter><AssessmentCenter /></MemoryRouter>)
    expect(await screen.findByRole('button', { name: '新建作业' })).toBeTruthy()
  })

  it('无 checklist:manage 时作业详情的绑定与自动回填入口收敛', async () => {
    api.fetchCurrentUser.mockResolvedValue({ username: 'u', roles: ['USER'], permissions: [] })
    api.fetchChecklistAssessment.mockResolvedValue({ ...ASSESSMENT, scans: [], projectId: 50 })
    api.fetchScanTasks.mockResolvedValue([{ id: 38, projectId: 50, status: 'COMPLETED' }])
    render(<MemoryRouter initialEntries={['/checklist/assessments/7']}><AssessmentDetail /></MemoryRouter>)

    // 写入口全部消失/禁用 + 给出原因（详情页与填写页签各一条）
    expect(screen.getAllByText(/没有「检查表管理」权限/).length).toBeGreaterThan(0)
    expect(screen.queryByRole('button', { name: '绑定' })).toBeNull()
    const autofill = screen.getByRole('button', { name: /执行自动回填/ })
    expect(autofill.disabled).toBe(true)
    // 读取不受影响：条款与判定照常展示
    expect(await screen.findByText('C2-1')).toBeTruthy()
  })

  it('无 checklist:manage 时填写页签的保存控件禁用（只读查看）', async () => {
    api.fetchCurrentUser.mockResolvedValue({ username: 'u', roles: ['USER'], permissions: [] })
    render(<MemoryRouter initialEntries={['/checklist/assessments/7']}><AssessmentDetail /></MemoryRouter>)

    await waitFor(() => expect(screen.findByText('C2-1')).toBeTruthy())
    // 人工判定下拉被禁用（保存走 PUT responses，挂 checklist:manage）
    await waitFor(() => {
      const select = screen.getByDisplayValue('CONFORM')
      expect(select.disabled).toBe(true)
    })
  })

  it('无 checklist:manage 时报告页签的重算/生成禁用，下载保持可用', async () => {
    api.fetchCurrentUser.mockResolvedValue({ username: 'u', roles: ['USER'], permissions: [] })
    render(<MemoryRouter initialEntries={['/checklist/assessments/7']}><AssessmentDetail /></MemoryRouter>)

    const recompute = await screen.findByRole('button', { name: /重算合成/ })
    expect(recompute.disabled).toBe(true)
    await waitFor(() => {
      const generate = screen.getByRole('button', { name: /生成报告/ })
      expect(generate.disabled).toBe(true)
    })
    // 下载是 GET 读端点（后端无注解）：保持可用，gating 不越界
    const download = screen.getByRole('button', { name: /下载报告/ })
    expect(download.disabled).toBe(false)
    // 详情页与报告页签各出一条说明
    expect(screen.getAllByText(/没有「检查表管理」权限/).length).toBeGreaterThan(0)
  })

  it('无 checklist:manage 时模板中心的入库按钮禁用', async () => {
    api.fetchCurrentUser.mockResolvedValue({ username: 'u', roles: ['USER'], permissions: [] })
    // preview（解析预览）端点无注解，读侧不受限：mock 一个结果让入库卡片渲染
    api.previewChecklistTemplate.mockResolvedValue({
      objectKey: 'k', checksum: 'c', itemCount: 1, sections: [],
      moduleCounts: {}, autoBound: {}, substitutions: [], warnings: [],
    })
    render(<MemoryRouter><ChecklistTemplateCenter /></MemoryRouter>)

    const input = document.querySelector('input[type="file"]')
    Object.defineProperty(input, 'files', { value: [new File(['x'], 't.docx')] })
    fireEvent.change(input)
    fireEvent.click(await screen.findByRole('button', { name: /解析预览/ }))

    const commit = await screen.findByRole('button', { name: /确认入库/ })
    expect(commit.disabled).toBe(true)
    // 入库被禁用的原因说明（Tooltip 悬停展示或旁注）可见
    fireEvent.mouseOver(commit.closest('span') || commit)
    expect(await screen.findByText(/没有「检查表管理」权限/)).toBeTruthy()
  })
})

// ── 评估作业删除（2026-12-17）：仅 DRAFT 可删，类型作业名防误删，报告不受影响 ──
describe('评估作业删除', () => {
  it('DRAFT 行显示删除按钮：确认对话框输入作业名后调用 deleteChecklistAssessment 并刷新列表', async () => {
    render(<MemoryRouter><AssessmentCenter /></MemoryRouter>)
    fireEvent.click(await screen.findByRole('button', { name: '删除' }))

    // 未输入作业名时确认按钮禁用（防误删）
    const confirm = screen.getByRole('button', { name: '确认删除' })
    expect(confirm.disabled).toBe(true)

    // MUI TextField 把 aria-label 挂在 FormControl 容器上而非 input 本身：容器内取 input
    fireEvent.change(
      document.querySelector('div[aria-label="请输入作业名以确认删除"] input'), {
        target: { value: 'OpenSCA 平台自评' },
      })
    expect(screen.getByRole('button', { name: '确认删除' }).disabled).toBe(false)

    fireEvent.click(confirm)
    await waitFor(() =>
      expect(api.deleteChecklistAssessment).toHaveBeenCalledWith(7))
    // 成功后刷新列表
    expect(api.fetchChecklistAssessments.mock.calls.length).toBeGreaterThanOrEqual(2)
  })

  it('非 DRAFT 行禁用删除并说明原因（先重开为 DRAFT）', async () => {
    api.fetchChecklistAssessments.mockResolvedValue([
      { assessmentId: 8, projectId: 50, projectName: 'p50', templateVersionId: 9,
        templateVersionNo: 1, name: '已提交作业', assessorOrg: '某客户', status: 'SUBMITTED',
        progress: { assessed: 3, total: 105 }, conflictCount: 0 },
    ])
    render(<MemoryRouter><AssessmentCenter /></MemoryRouter>)

    const button = await screen.findByRole('button', { name: '删除' })
    expect(button.disabled).toBe(true)
    fireEvent.mouseOver(button.closest('span') || button)
    expect(await screen.findByText(/请先在作业详情页评审（SUBMITTED→REVIEWED）并重开（→DRAFT）/)).toBeTruthy()
    expect(api.deleteChecklistAssessment).not.toHaveBeenCalled()
  })

  it('无 checklist:manage 时不渲染删除按钮（fail-closed）', async () => {
    api.fetchCurrentUser.mockResolvedValue({ username: 'u', roles: ['USER'], permissions: [] })
    render(<MemoryRouter><AssessmentCenter /></MemoryRouter>)

    expect(await screen.findByText('OpenSCA 平台自评')).toBeTruthy()
    expect(screen.queryByRole('button', { name: '删除' })).toBeNull()
  })

  it('后端 409（状态门）时把可读原因展示出来且列表不刷新', async () => {
    api.deleteChecklistAssessment.mockRejectedValue({
      status: 409,
      response: { data: { message: '检查表作业状态为 SUBMITTED，不可删除（已提交/已评审/已锁定的作业不可删除；请先重开为 DRAFT）' } },
    })
    render(<MemoryRouter><AssessmentCenter /></MemoryRouter>)
    fireEvent.click(await screen.findByRole('button', { name: '删除' }))
    fireEvent.change(
      document.querySelector('div[aria-label="请输入作业名以确认删除"] input'), {
        target: { value: 'OpenSCA 平台自评' },
      })
    fireEvent.click(screen.getByRole('button', { name: '确认删除' }))

    await waitFor(() => expect(screen.getByText(/请先重开为 DRAFT/)).toBeTruthy())
    // 列表没有刷新（删除没成功）
    expect(api.fetchChecklistAssessments.mock.calls.length).toBe(1)
  })
})