import React from 'react'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import ProjectStageTimeline from '../pages/ProjectStageTimeline'
import { fetchProjectStages, advanceProjectStage } from '../api/stages'

// 评估阶段时间线（2026-12-18 P0 编排骨架）：锁定「渲染 7 阶段 + 状态 chip」
// 「推进按钮调用 API 并刷新」「dataSummary 行渲染」「失败降级不破坏页面」四条契约。
vi.mock('../api/stages', () => ({
  fetchProjectStages: vi.fn(),
  advanceProjectStage: vi.fn(),
  listStageEvidence: vi.fn(),
  downloadStageEvidence: vi.fn(),
  addStageEvidenceLink: vi.fn(),
  deleteStageEvidence: vi.fn(),
}))

// 权限：默认授予 project:edit（推进控件的显隐用例单独 mock）
vi.mock('../hooks/usePermissions', () => ({
  usePermissions: () => ({ permissions: ['project:edit'], loading: false, has: () => true }),
}))

const STAGES = {
  projectId: 7,
  projectName: '阶段演示项目',
  items: [
    { stageNo: 1, stageKey: 'asset_intake', stageName: '资产接入', status: 'COMPLETED', owner: '张三', note: null,
      startedAt: '2026-12-18T01:00:00Z', completedAt: '2026-12-18T02:00:00Z',
      dataSummary: { assetCount: 3 } },
    { stageNo: 2, stageKey: 'auto_scan', stageName: '自动化检测', status: 'IN_PROGRESS', owner: null, note: null,
      startedAt: '2026-12-18T03:00:00Z', completedAt: null,
      dataSummary: { latestScanTaskId: 9, latestScanStatus: 'COMPLETED', findingCount: 12 } },
    { stageNo: 3, stageKey: 'dep_governance', stageName: '依赖治理', status: 'PENDING', owner: null, note: null,
      startedAt: null, completedAt: null,
      dataSummary: { reachabilityFindingCount: 5 } },
    { stageNo: 4, stageKey: 'sbom_transparency', stageName: 'SBOM 透明化', status: 'PENDING', owner: null, note: null,
      startedAt: null, completedAt: null,
      dataSummary: { sbomCount: 2 } },
    { stageNo: 5, stageKey: 'risk_grading', stageName: '风险定级', status: 'PENDING', owner: null, note: null,
      startedAt: null, completedAt: null,
      dataSummary: { latestReportId: 7, reportCount: 4 } },
    { stageNo: 6, stageKey: 'closed_loop', stageName: '闭环处置', status: 'BLOCKED', owner: '李四', note: '上游依赖待确认',
      startedAt: null, completedAt: null,
      dataSummary: { planOpenCount: 3, planDoneCount: 2, retestCount: 6 } },
    { stageNo: 7, stageKey: 'trusted_verify', stageName: '可信验证', status: 'PENDING', owner: null, note: null,
      startedAt: null, completedAt: null,
      dataSummary: { artifactSha256: null, artifactSha256Available: false,
        note: '制品 SHA-256 哈希留档能力尚未上线（P0 不建哈希），如实标注为 null' } },
  ],
}

describe('项目详情 · 评估阶段时间线', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    fetchProjectStages.mockResolvedValue(STAGES)
    advanceProjectStage.mockResolvedValue({})
  })

  it('渲染七个阶段与状态 chip', async () => {
    render(<ProjectStageTimeline projectId="7" />)

    expect(await screen.findByTestId('project-stage-timeline')).toBeTruthy()
    expect(screen.getByText('资产接入')).toBeTruthy()
    expect(screen.getByText('自动化检测')).toBeTruthy()
    expect(screen.getByText('依赖治理')).toBeTruthy()
    expect(screen.getByText('SBOM 透明化')).toBeTruthy()
    expect(screen.getByText('风险定级')).toBeTruthy()
    expect(screen.getByText('闭环处置')).toBeTruthy()
    expect(screen.getByText('可信验证')).toBeTruthy()

    const chips = screen.getAllByTestId('project-stage-status-chip')
    expect(chips.length).toBeGreaterThanOrEqual(7)
    const labels = chips.map((c) => c.textContent)
    expect(labels).toContain('已完成')
    expect(labels).toContain('进行中')
    expect(labels).toContain('待开始')
    expect(labels).toContain('受阻')
  })

  it('渲染 dataSummary 行与负责人、备注', async () => {
    render(<ProjectStageTimeline projectId="7" />)

    expect(await screen.findByText(/资产 3/)).toBeTruthy()
    expect(screen.getByText(/发现 12/)).toBeTruthy()
    expect(screen.getByText(/上次扫描 COMPLETED/)).toBeTruthy()
    expect(screen.getByText(/可达性发现 5/)).toBeTruthy()
    expect(screen.getByText(/SBOM 记录 2/)).toBeTruthy()
    expect(screen.getByText(/报告 4/)).toBeTruthy()
    expect(screen.getByText(/整改中 3 · 已完成 2 · 复测 6/)).toBeTruthy()
    // 负责人与备注
    expect(screen.getByText('张三')).toBeTruthy()
    expect(screen.getByText('李四')).toBeTruthy()
    expect(screen.getByText('上游依赖待确认')).toBeTruthy()
    // 阶段 7 如实降级口径
    expect(screen.getByText(/哈希留档能力尚未上线/)).toBeTruthy()
  })

  it('推进按钮调用 API 并刷新时间线', async () => {
    const user = userEvent.setup()
    render(<ProjectStageTimeline projectId="7" />)

    // 阶段 2 IN_PROGRESS → 「标记完成」打开备注对话框 → 确认后调用 API 并刷新
    await screen.findByText('自动化检测')
    await user.click(screen.getAllByRole('button', { name: '标记完成' })[0])
    const noteInput = await screen.findByTestId('project-stage-note-input-2')
    await user.type(noteInput, '扫描完成')
    await user.click(screen.getByRole('button', { name: '确认' }))

    await waitFor(() => {
      expect(advanceProjectStage).toHaveBeenCalledWith('7', 2, {
        status: 'COMPLETED',
        owner: undefined,
        note: '扫描完成',
      })
      expect(fetchProjectStages).toHaveBeenCalledTimes(2)
    })
  })

  it('409 顺序冲突时展示可读错误', async () => {
    const user = userEvent.setup()
    advanceProjectStage.mockRejectedValue(
      Object.assign(new Error('阶段 2 不能 COMPLETED：前序阶段未全部 COMPLETED'), { status: 409 }),
    )
    render(<ProjectStageTimeline projectId="7" />)

    await screen.findByText('自动化检测')
    await user.click(screen.getAllByRole('button', { name: '标记完成' })[0])
    await user.click(await screen.findByRole('button', { name: '确认' }))

    expect(await screen.findByText(/阶段 2 不能 COMPLETED/)).toBeTruthy()
    // 页面主体仍在
    expect(screen.getByText('资产接入')).toBeTruthy()
  })

  it('门禁 409 时整列渲染失败规则（P1）', async () => {
    const user = userEvent.setup()
    const gateFailures = [
      { rule: 'sbom_transparency_no_sbom', message: '透明化未完成：尚未生成 SBOM' },
      { rule: 'risk_grading_no_report', message: '风险定级未完成：尚未生成风险报告' },
    ]
    advanceProjectStage.mockRejectedValue(
      Object.assign(new Error('阶段 4 准出条件未通过：'), {
        status: 409,
        gate: { passed: false, failures: gateFailures },
      }),
    )
    render(<ProjectStageTimeline projectId="7" />)

    await screen.findByText('SBOM 透明化')
    await user.click(screen.getAllByRole('button', { name: '标记完成' })[0])
    await user.click(await screen.findByRole('button', { name: '确认' }))

    const area = await screen.findByTestId('stage-gate-failures-2')
    expect(area).toBeTruthy()
    // 全量失败规则一次可见，不只第一条（渲染带「· 」前缀，用子串匹配）
    expect(screen.getByText(/透明化未完成：尚未生成 SBOM/)).toBeTruthy()
    expect(screen.getByText(/风险定级未完成：尚未生成风险报告/)).toBeTruthy()
    // 顶部 notice 仍显示服务端消息（gate 区标题也含「准出」，用完整短语区分）
    expect(screen.getByText('阶段 4 准出条件未通过：')).toBeTruthy()
  })

  it('COMPLETED 阶段带 reopened 标记时渲染回环徽章（P1）', async () => {
    fetchProjectStages.mockResolvedValue({
      ...STAGES,
      items: STAGES.items.map((s, i) => (
        i === 0 ? { ...s, reopened: true, reopenReason: '检测到复测回环（RETEST_RESOLVED）' } : s)),
    })
    render(<ProjectStageTimeline projectId="7" />)

    const badge = await screen.findByTestId('stage-reopen-badge-1')
    expect(badge.textContent).toContain('回环待复核')
    // 非回环阶段没有徽章
    expect(screen.queryByTestId('stage-reopen-badge-2')).toBeNull()
  })

  it('接口失败时展示错误 Alert 不破坏页面', async () => {
    fetchProjectStages.mockRejectedValue(new Error('阶段时间线加载失败'))
    render(<ProjectStageTimeline projectId="7" />)

    expect(await screen.findByText('阶段时间线加载失败')).toBeTruthy()
    expect(screen.queryByTestId('project-stage-timeline')).toBeNull()
  })

  it('无 project:edit 时不渲染推进控件', async () => {
    vi.resetModules()
    const permissions = vi.doMock('../hooks/usePermissions', () => ({
      usePermissions: () => ({ permissions: [], loading: false, has: () => false }),
    }))
    void permissions
    const { default: Timeline } = await import('../pages/ProjectStageTimeline')
    render(<Timeline projectId="7" />)

    await screen.findByText('资产接入')
    expect(screen.queryByRole('button', { name: '标记完成' })).toBeNull()
    expect(screen.queryByRole('button', { name: '开始' })).toBeNull()
    expect(screen.queryByRole('button', { name: '标记受阻' })).toBeNull()
  })
})
