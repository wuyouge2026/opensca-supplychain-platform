import React from 'react'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import ProjectStageTimeline from '../pages/ProjectStageTimeline'
import {
  fetchProjectStages,
  advanceProjectStage,
  listStageEvidence,
  downloadStageEvidence,
  addStageEvidenceLink,
} from '../api/stages'

// P3 阶段证据区（2026-12-19）：展开证据列表 / 上传型下载 / 链接型打开 / 手工登记链接。
vi.mock('../api/stages', () => ({
  fetchProjectStages: vi.fn(),
  advanceProjectStage: vi.fn(),
  listStageEvidence: vi.fn(),
  downloadStageEvidence: vi.fn(),
  addStageEvidenceLink: vi.fn(),
  deleteStageEvidence: vi.fn(),
}))

vi.mock('../hooks/usePermissions', () => ({
  usePermissions: () => ({ permissions: ['project:edit'], loading: false, has: () => true }),
}))

const STAGES = {
  projectId: 7,
  projectName: '证据演示项目',
  items: [
    { stageNo: 2, stageKey: 'auto_scan', stageName: '自动化检测', status: 'IN_PROGRESS',
      owner: null, note: null, startedAt: null, completedAt: null,
      dataSummary: { findingCount: 3 } },
  ],
}

const EVIDENCE = [
  { id: 9, stageNo: 2, evidenceType: 'manual_upload', fileOrLink: 'evidence/1/7/2/abc.pdf',
    sha256: 'ab'.repeat(32), description: '上传件说明', createdBy: 'alice',
    createdAt: '2026-12-19T01:00:00Z' },
  { id: 10, stageNo: 2, evidenceType: 'manual_upload', fileOrLink: 'https://example.com/scope.pdf',
    sha256: null, description: '外部链接说明', createdBy: 'bob',
    createdAt: '2026-12-19T02:00:00Z' },
  { id: 11, stageNo: 2, evidenceType: 'finding_review', fileOrLink: 'finding_review/5',
    sha256: null, description: '自动采集', createdBy: 'system',
    createdAt: '2026-12-19T03:00:00Z' },
]

describe('项目详情 · 阶段证据区', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    fetchProjectStages.mockResolvedValue(STAGES)
    advanceProjectStage.mockResolvedValue({})
    listStageEvidence.mockResolvedValue({ projectId: 7, stageNo: 2, items: EVIDENCE })
    downloadStageEvidence.mockResolvedValue(undefined)
    addStageEvidenceLink.mockResolvedValue({ id: 12 })
  })

  it('展开证据列表：类型徽标/文件标识/描述/登记人；上传型有下载、链接型有打开链接', async () => {
    const user = userEvent.setup()
    render(<ProjectStageTimeline projectId="7" />)

    await user.click(await screen.findByTestId('project-stage-evidence-toggle-2'))
    expect(await screen.findByTestId('project-stage-evidence-item-2-9')).toBeTruthy()

    expect(screen.getByTestId('project-stage-evidence-type-2-9').textContent).toBe('manual_upload')
    expect(screen.getByTestId('project-stage-evidence-file-2-9').textContent)
      .toBe('evidence/1/7/2/abc.pdf')
    expect(screen.getByText('上传件说明')).toBeTruthy()
    expect(screen.getByText(/alice/)).toBeTruthy()
    expect(screen.getByText('外部链接说明')).toBeTruthy()
    expect(screen.getByText(/bob/)).toBeTruthy()
    expect(listStageEvidence).toHaveBeenCalledWith('7', 2)

    // 上传型：下载按钮；无「打开链接」
    expect(screen.getByTestId('project-stage-evidence-download-2-9')).toBeTruthy()
    expect(screen.queryByTestId('project-stage-evidence-open-2-9')).toBeNull()
    // 链接型：打开链接（href 指向原链接）；无下载按钮
    const open = screen.getByTestId('project-stage-evidence-open-2-10')
    expect(open.getAttribute('href')).toBe('https://example.com/scope.pdf')
    expect(open.getAttribute('target')).toBe('_blank')
    expect(screen.queryByTestId('project-stage-evidence-download-2-10')).toBeNull()
    // 自动采集的内部标识（非上传型、非 http 链接）：不渲染打开/下载
    expect(screen.queryByTestId('project-stage-evidence-open-2-11')).toBeNull()
    expect(screen.queryByTestId('project-stage-evidence-download-2-11')).toBeNull()
  })

  it('点击下载调用下载 API 并带上对象键尾段文件名', async () => {
    const user = userEvent.setup()
    render(<ProjectStageTimeline projectId="7" />)

    await user.click(await screen.findByTestId('project-stage-evidence-toggle-2'))
    await user.click(await screen.findByTestId('project-stage-evidence-download-2-9'))

    await waitFor(() => {
      expect(downloadStageEvidence).toHaveBeenCalledWith('7', 2, 9, 'abc.pdf')
    })
  })

  it('手工登记链接后调用 POST 并刷新证据列表', async () => {
    const user = userEvent.setup()
    render(<ProjectStageTimeline projectId="7" />)

    await user.click(await screen.findByTestId('project-stage-evidence-toggle-2'))
    await screen.findByTestId('project-stage-evidence-item-2-9')
    await user.type(screen.getByTestId('project-stage-evidence-link-input-2'),
      'https://example.com/new.pdf')
    await user.type(screen.getByTestId('project-stage-evidence-desc-input-2'), '补充说明')
    await user.click(screen.getByTestId('project-stage-evidence-add-2'))

    await waitFor(() => {
      expect(addStageEvidenceLink).toHaveBeenCalledWith('7', 2, {
        link: 'https://example.com/new.pdf',
        description: '补充说明',
      })
    })
    await waitFor(() => expect(listStageEvidence).toHaveBeenCalledTimes(2))
  })

  it('证据加载失败时展示可读错误不破坏时间线', async () => {
    listStageEvidence.mockRejectedValue(new Error('证据加载失败'))
    const user = userEvent.setup()
    render(<ProjectStageTimeline projectId="7" />)

    await user.click(await screen.findByTestId('project-stage-evidence-toggle-2'))
    expect(await screen.findByTestId('project-stage-evidence-error-2')).toBeTruthy()
    expect(screen.getByText('自动化检测')).toBeTruthy()
  })
})
