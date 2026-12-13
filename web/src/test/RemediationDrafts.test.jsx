import React from 'react'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import RemediationDrafts, { resolveStaleWarning } from '../pages/RemediationDrafts'
import {
  fetchFindingDetail,
  getRemediationDraft,
  getRemediationStatus,
  listRemediationDrafts,
  reviewRemediationDraft,
} from '../api/client'

vi.mock('../hooks/usePermissions', () => ({
  usePermissions: () => ({ permissions: [], loading: false, has: () => true }),
}))
vi.mock('../api/client', () => ({
  getRemediationStatus: vi.fn(),
  listRemediationDrafts: vi.fn(),
  getRemediationDraft: vi.fn(),
  updateRemediationDraft: vi.fn(),
  reviewRemediationDraft: vi.fn(),
  deleteRemediationDraft: vi.fn(),
  fetchFindingDetail: vi.fn(),
}))

const ROW = {
  id: 5,
  findingId: 42,
  title: 'lodash 修复建议',
  component: 'lodash@4.17.11',
  severity: 'high',
  status: 'DRAFT',
  source: 'LLM',
  model: 'test-model',
  updatedAt: '2026-09-17T10:00:00Z',
}

const DETAIL = {
  ...ROW,
  content: '① 问题定位\n② 修复方案',
  promptVersion: 'v1',
  createdAt: '2026-09-17T10:00:00Z',
  findingUpdatedAt: '2026-09-17T10:00:00Z',
  reviewComment: null,
  reviewedBy: null,
  reviewedAt: null,
}

function renderPage(entry = '/remediation-drafts') {
  return render(
    <MemoryRouter initialEntries={[entry]}>
      <RemediationDrafts />
    </MemoryRouter>,
  )
}

describe('修复建议草稿箱', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    getRemediationStatus.mockResolvedValue({ enabled: true, available: true, llmAvailable: true })
    listRemediationDrafts.mockResolvedValue([])
  })

  it('列表加载失败时展示可读错误而不是空白页', async () => {
    listRemediationDrafts.mockRejectedValue(new Error('草稿列表加载失败'))

    renderPage()

    await waitFor(() => expect(screen.getByText('草稿列表加载失败')).toBeTruthy())
  })

  it('功能关闭时给出明确提示', async () => {
    getRemediationStatus.mockResolvedValue({ enabled: false, available: false, llmAvailable: true })

    renderPage()

    await waitFor(() => expect(screen.getByText(/OPENSCA_REMEDIATION_ENABLED=false/)).toBeTruthy())
  })

  it('大模型未配置时引导去配置，而不是让用户白点', async () => {
    getRemediationStatus.mockResolvedValue({ enabled: true, available: false, llmAvailable: false })

    renderPage()

    await waitFor(() => expect(screen.getByText(/大模型未启用或未配置/)).toBeTruthy())
  })

  it('打开草稿后明确声明"审核不回写业务数据"，认可需二次确认', async () => {
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true)
    listRemediationDrafts.mockResolvedValue([ROW])
    getRemediationDraft.mockResolvedValue(DETAIL)
    fetchFindingDetail.mockResolvedValue({ id: 42, updatedAt: '2026-09-17T10:00:00Z' })
    reviewRemediationDraft.mockResolvedValue({ ...DETAIL, status: 'APPROVED' })

    renderPage()
    await waitFor(() => expect(screen.getByText('lodash 修复建议')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('remediation-draft-row-5'))

    // 界面必须把"零回写"说清楚，避免用户以为点了认可就等于把风险标记为已修复
    await waitFor(() => expect(screen.getByText(/须经人工审核后才可作为修复工作的依据/)).toBeTruthy())
    expect(screen.getByText(/不会把内容写入风险发现/)).toBeTruthy()
    expect(screen.getByText(/① 问题定位/)).toBeTruthy()

    fireEvent.click(screen.getByLabelText('remediation-approve'))

    await waitFor(() => expect(reviewRemediationDraft).toHaveBeenCalledWith(5, 'APPROVE', ''))
    expect(confirmSpy).toHaveBeenCalled()
    confirmSpy.mockRestore()
  })

  it('取消确认时不下发审核请求', async () => {
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(false)
    listRemediationDrafts.mockResolvedValue([ROW])
    getRemediationDraft.mockResolvedValue(DETAIL)
    fetchFindingDetail.mockResolvedValue({ id: 42, updatedAt: '2026-09-17T10:00:00Z' })

    renderPage()
    await waitFor(() => expect(screen.getByText('lodash 修复建议')).toBeTruthy())
    fireEvent.click(screen.getByLabelText('remediation-draft-row-5'))
    await waitFor(() => expect(screen.getByLabelText('remediation-approve')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('remediation-approve'))

    expect(reviewRemediationDraft).not.toHaveBeenCalled()
    confirmSpy.mockRestore()
  })

  it('已审核的草稿不再显示审核按钮（正文冻结）', async () => {
    listRemediationDrafts.mockResolvedValue([{ ...ROW, status: 'APPROVED' }])
    getRemediationDraft.mockResolvedValue({ ...DETAIL, status: 'APPROVED', reviewedBy: 'alice' })
    fetchFindingDetail.mockResolvedValue({ id: 42, updatedAt: '2026-09-17T10:00:00Z' })

    renderPage('/remediation-drafts?draft=5')

    await waitFor(() => expect(screen.getByText(/已由 alice/)).toBeTruthy())
    expect(screen.queryByLabelText('remediation-approve')).toBeNull()
    expect(screen.queryByLabelText('remediation-edit')).toBeNull()
  })

  it('resolveStaleWarning：依据版本变化时提示过期；取不到发现时不提示', async () => {
    fetchFindingDetail.mockResolvedValue({ id: 42, updatedAt: '2026-09-18T00:00:00Z' })
    const warning = await resolveStaleWarning({
      findingId: 42,
      findingUpdatedAt: '2026-09-17T10:00:00Z',
    })
    expect(warning).toContain('依据可能已过期')

    fetchFindingDetail.mockResolvedValue({ id: 42, updatedAt: '2026-09-17T10:00:00Z' })
    expect(await resolveStaleWarning({ findingId: 42, findingUpdatedAt: '2026-09-17T10:00:00Z' })).toBe('')

    fetchFindingDetail.mockRejectedValue(new Error('风险发现不存在: 42'))
    expect(await resolveStaleWarning({ findingId: 42, findingUpdatedAt: '2026-09-17T10:00:00Z' })).toBe('')
  })
})