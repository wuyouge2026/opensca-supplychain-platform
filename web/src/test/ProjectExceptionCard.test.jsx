import React from 'react'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import ProjectExceptionCard from '../pages/ProjectExceptionCard'
import {
  fetchProjectExceptions,
  createProjectException,
  revokeProjectException,
} from '../api/exceptions'

// 例外审批卡片（2026-12-19 P2-b）：锁定「列表渲染 + 状态 chip」
// 「ADMIN 创建/撤销调用 API」「非 ADMIN 无创建/撤销按钮」「失败降级」四条契约。
vi.mock('../api/exceptions', () => ({
  fetchProjectExceptions: vi.fn(),
  createProjectException: vi.fn(),
  revokeProjectException: vi.fn(),
  EXCEPTION_STATUS_META: {
    ACTIVE: { label: '生效中', color: 'success' },
    EXPIRED: { label: '已到期', color: 'default' },
    REVOKED: { label: '已撤销', color: 'error' },
  },
  RISK_LEVEL_LABELS: { critical: '严重', high: '高危', medium: '中危', low: '低危' },
}))

// 权限：默认管理员（创建/撤销控件的显隐用例单独 mock）
vi.mock('../hooks/usePermissions', () => ({
  usePermissions: () => ({ permissions: ['project:edit'], loading: false, isAdmin: true, has: () => true }),
}))

const ITEMS = [
  { id: 1, findingId: 7, riskLevel: 'high', reason: '历史遗留组件无法升级',
    compensation: '部署在隔离网段', approver: '王总', validUntil: '2027-01-15',
    expired: false, status: 'ACTIVE', createdBy: 'admin', createdAt: '2026-12-19T00:00:00Z' },
  { id: 2, findingId: null, riskLevel: 'medium', reason: '中危接受',
    compensation: '年度复审', approver: '李总', validUntil: '2026-12-01',
    expired: true, status: 'EXPIRED', createdBy: 'admin', createdAt: '2026-12-01T00:00:00Z' },
  { id: 3, findingId: 9, riskLevel: 'critical', reason: '误报申请',
    compensation: '人工确认', approver: '赵总', validUntil: '2027-06-01',
    expired: false, status: 'REVOKED', createdBy: 'admin', createdAt: '2026-12-05T00:00:00Z' },
]

describe('项目详情 · 例外审批卡片', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    fetchProjectExceptions.mockResolvedValue({ projectId: 7, projectName: '演示项目', items: ITEMS })
    createProjectException.mockResolvedValue({ id: 99, status: 'ACTIVE' })
    revokeProjectException.mockResolvedValue({ id: 1, status: 'REVOKED' })
  })

  it('渲染例外列表与三态状态 chip（ACTIVE/EXPIRED/REVOKED）', async () => {
    render(<ProjectExceptionCard projectId="7" />)

    expect(await screen.findByTestId('exception-card')).toBeTruthy()
    expect(screen.getByText(/历史遗留组件无法升级/)).toBeTruthy()
    expect(screen.getByText(/部署在隔离网段/)).toBeTruthy()
    // 审批人元素（chip 文本与「审批人: 王总」两处出现，取审批人字段）
    expect(screen.getByText('审批人: 王总')).toBeTruthy()
    // 状态 chip 三态
    expect(screen.getByTestId('exception-status-chip-1').textContent).toContain('生效中')
    expect(screen.getByTestId('exception-status-chip-2').textContent).toContain('已到期')
    expect(screen.getByTestId('exception-status-chip-3').textContent).toContain('已撤销')
    // 发现关联与项目级例外（无 findingId 不渲染发现 chip）
    expect(screen.getByText('发现 #7')).toBeTruthy()
    expect(screen.queryByText('发现 #2')).toBeNull()
  })

  it('ADMIN 创建例外：必填校验 + 调用 API + 刷新列表', async () => {
    const user = userEvent.setup()
    render(<ProjectExceptionCard projectId="7" />)

    await screen.findByTestId('exception-card')
    await user.click(screen.getByTestId('exception-create-open'))
    await user.type(await screen.findByTestId('exception-reason-input'), '组件无补丁可用')
    await user.type(screen.getByTestId('exception-compensation-input'), 'WAF 拦截对应路径')
    await user.type(screen.getByTestId('exception-approver-input'), '王总')
    await user.type(screen.getByTestId('exception-validuntil-input'), '2027-01-15')
    await user.click(screen.getByTestId('exception-create-submit'))

    await waitFor(() => {
      expect(createProjectException).toHaveBeenCalledWith('7', {
        findingId: null,
        riskLevel: 'high',
        reason: '组件无补丁可用',
        compensation: 'WAF 拦截对应路径',
        approver: '王总',
        validUntil: '2027-01-15',
      })
      expect(fetchProjectExceptions).toHaveBeenCalledTimes(2)
    })
  })

  it('ADMIN 撤销例外：调用 API 并刷新列表', async () => {
    const user = userEvent.setup()
    render(<ProjectExceptionCard projectId="7" />)

    await screen.findByTestId('exception-card')
    await user.click(screen.getByTestId('exception-revoke-1'))

    await waitFor(() => {
      expect(revokeProjectException).toHaveBeenCalledWith('7', 1)
      expect(fetchProjectExceptions).toHaveBeenCalledTimes(2)
    })
  })

  it('非 ADMIN：无创建与撤销按钮（列表仍可读）', async () => {
    vi.resetModules()
    vi.doMock('../hooks/usePermissions', () => ({
      usePermissions: () => ({ permissions: [], loading: false, isAdmin: false, has: () => false }),
    }))
    const { default: Card } = await import('../pages/ProjectExceptionCard')
    render(<Card projectId="7" />)

    expect(await screen.findByTestId('exception-card')).toBeTruthy()
    expect(screen.queryByTestId('exception-create-open')).toBeNull()
    expect(screen.queryByTestId('exception-revoke-1')).toBeNull()
    // 列表照常可读
    expect(screen.getByText(/历史遗留组件无法升级/)).toBeTruthy()
  })

  it('接口失败时展示错误 Alert 不破坏页面', async () => {
    fetchProjectExceptions.mockRejectedValue(new Error('例外审批加载失败'))
    render(<ProjectExceptionCard projectId="7" />)

    expect(await screen.findByText('例外审批加载失败')).toBeTruthy()
    expect(screen.queryByTestId('exception-card')).toBeNull()
  })

  it('撤销失败时 notice 展示服务端消息（409 重复撤销）', async () => {
    const user = userEvent.setup()
    revokeProjectException.mockRejectedValue(
      Object.assign(new Error('例外 1 已撤销，不能重复撤销'), { status: 409 }))
    render(<ProjectExceptionCard projectId="7" />)

    await screen.findByTestId('exception-card')
    await user.click(screen.getByTestId('exception-revoke-1'))

    expect(await screen.findByText(/不能重复撤销/)).toBeTruthy()
    expect(screen.getByTestId('exception-card')).toBeTruthy()
  })
})
