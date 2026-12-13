import React from 'react'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import CopilotDrawer, { CopilotActionCard } from '../components/CopilotDrawer'
import {
  cancelCopilotAction,
  confirmCopilotAction,
  copilotChat,
  getCopilotStatus,
} from '../api/client'

// 只替换会发请求的函数；buildCopilotChatPayload 等纯函数保留真实实现。
vi.mock('../api/client', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    getCopilotStatus: vi.fn(),
    copilotChat: vi.fn(),
    confirmCopilotAction: vi.fn(),
    cancelCopilotAction: vi.fn(),
  }
})

const futureIso = (ms = 9 * 60 * 1000) => new Date(Date.now() + ms).toISOString()

/** 与 /chat 的 proposedAction 契约一致（spring-api CopilotActionService.propose）。 */
function proposal(overrides = {}) {
  return {
    proposalId: 'p-1',
    actionId: 'finding.review',
    actionName: '风险复核',
    targetCount: 3,
    preview: [
      { findingId: 11, title: '原型污染漏洞', severity: 'high', componentName: 'lodash' },
      { findingId: 12, title: 'SSRF 漏洞', severity: 'medium', componentName: 'axios' },
      { findingId: 13, title: '反序列化漏洞', severity: 'critical', componentName: 'jackson-databind' },
    ],
    expiresAt: futureIso(),
    ...overrides,
  }
}

describe('Copilot 动作确认卡片', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('提案渲染为确认卡片并逐条列出影响项', () => {
    render(<CopilotActionCard proposal={proposal()} />)

    expect(screen.getByText('⚠ 将要执行：风险复核')).toBeTruthy()
    expect(screen.getByText('影响 3 条（上限 5）')).toBeTruthy()
    // 只给条数不够：人要能逐条核对到底会改哪几条
    expect(screen.getAllByTestId('copilot-action-preview-item')).toHaveLength(3)
    expect(screen.getByText('high lodash 原型污染漏洞')).toBeTruthy()
    expect(screen.getByText('medium axios SSRF 漏洞')).toBeTruthy()
    expect(screen.getByText('critical jackson-databind 反序列化漏洞')).toBeTruthy()
  })

  it('标题写「将要执行」而不是「已完成」', () => {
    render(<CopilotActionCard proposal={proposal()} />)

    expect(screen.getByText(/将要执行/)).toBeTruthy()
    expect(screen.queryByText(/已完成/)).toBeNull()
    expect(screen.queryByText(/已执行/)).toBeNull()
    // 有效期只用轻量相对提示，不做倒计时
    expect(screen.getByText('9 分钟后失效')).toBeTruthy()
  })

  it('点确认调用接口并显示结果', async () => {
    confirmCopilotAction.mockResolvedValue({ executed: true, targetCount: 3, results: [] })

    render(<CopilotActionCard proposal={proposal()} />)
    fireEvent.click(screen.getByLabelText('copilot-action-confirm'))

    await waitFor(() => expect(confirmCopilotAction).toHaveBeenCalledWith('p-1'))
    await waitFor(() => expect(screen.getByText('已执行：3 条风险已标记为该状态')).toBeTruthy())
    // 结果行替换卡片：不能再点第二次，也不该继续显示“将要执行”
    expect(screen.queryByLabelText('copilot-action-confirm')).toBeNull()
    expect(screen.queryByText('影响 3 条（上限 5）')).toBeNull()
  })

  it('过期态显示失效且确认按钮不可用', () => {
    render(<CopilotActionCard proposal={proposal({ expiresAt: new Date(Date.now() - 60 * 1000).toISOString() })} />)

    expect(screen.getByText('已过期')).toBeTruthy()
    const confirm = screen.getByLabelText('copilot-action-confirm')
    expect(confirm).toBeDisabled()
    expect(screen.getByLabelText('copilot-action-cancel')).toBeDisabled()

    fireEvent.click(confirm)
    expect(confirmCopilotAction).not.toHaveBeenCalled()
  })

  it('取消调用取消接口', async () => {
    cancelCopilotAction.mockResolvedValue(undefined)

    render(<CopilotActionCard proposal={proposal()} />)
    fireEvent.click(screen.getByLabelText('copilot-action-cancel'))

    await waitFor(() => expect(cancelCopilotAction).toHaveBeenCalledWith('p-1'))
    await waitFor(() => expect(screen.getByText(/已取消/)).toBeTruthy())
    expect(confirmCopilotAction).not.toHaveBeenCalled()
  })

  it('确认请求进行中时禁用按钮，双击只发一次请求', async () => {
    let resolveConfirm
    confirmCopilotAction.mockReturnValue(new Promise((resolve) => { resolveConfirm = resolve }))

    render(<CopilotActionCard proposal={proposal()} />)
    const confirm = screen.getByLabelText('copilot-action-confirm')
    fireEvent.click(confirm)
    fireEvent.click(confirm)

    await waitFor(() => expect(confirmCopilotAction).toHaveBeenCalledTimes(1))
    expect(screen.getByLabelText('copilot-action-confirm')).toBeDisabled()
    expect(screen.getByLabelText('copilot-action-cancel')).toBeDisabled()
    expect(screen.getByText(/执行中/)).toBeTruthy()

    resolveConfirm({ executed: true, targetCount: 3, results: [] })
    await waitFor(() => expect(screen.getByText(/已执行：3 条/)).toBeTruthy())
    expect(confirmCopilotAction).toHaveBeenCalledTimes(1)
  })

  it('409 时展示后端消息并让卡片不可再操作', async () => {
    const error = new Error('提案已过期（有效期 10 分钟），不会执行；请重新发起提案')
    error.status = 409
    confirmCopilotAction.mockRejectedValue(error)

    render(<CopilotActionCard proposal={proposal()} />)
    fireEvent.click(screen.getByLabelText('copilot-action-confirm'))

    await waitFor(() => expect(screen.getByText(/提案已过期（有效期 10 分钟），不会执行/)).toBeTruthy())
    expect(screen.getByLabelText('copilot-action-confirm')).toBeDisabled()
    expect(screen.getByLabelText('copilot-action-cancel')).toBeDisabled()
  })

  it('403 时展示消息，卡片保留但按钮禁用', async () => {
    const error = new Error('没有权限执行该动作（需要 finding:review）')
    error.status = 403
    confirmCopilotAction.mockRejectedValue(error)

    render(<CopilotActionCard proposal={proposal()} />)
    fireEvent.click(screen.getByLabelText('copilot-action-confirm'))

    await waitFor(() => expect(screen.getByText(/没有权限执行该动作/)).toBeTruthy())
    expect(screen.getByText('影响 3 条（上限 5）')).toBeTruthy()
    expect(screen.getByLabelText('copilot-action-confirm')).toBeDisabled()
    expect(screen.getByLabelText('copilot-action-cancel')).toBeDisabled()
  })

  it('打开期间过了有效期，再点确认不发请求并显示已过期', async () => {
    const base = new Date('2026-12-13T10:00:00Z').getTime()
    const nowSpy = vi.spyOn(Date, 'now').mockReturnValue(base)

    render(<CopilotActionCard proposal={proposal({ expiresAt: new Date(base + 60 * 1000).toISOString() })} />)
    expect(screen.getByText('1 分钟后失效')).toBeTruthy()

    nowSpy.mockReturnValue(base + 120 * 1000)
    fireEvent.click(screen.getByLabelText('copilot-action-confirm'))

    await waitFor(() => expect(screen.getByText('已过期')).toBeTruthy())
    expect(confirmCopilotAction).not.toHaveBeenCalled()
  })

  it('聊天返回 proposedAction 时，卡片挂在对应助手消息上', async () => {
    getCopilotStatus.mockResolvedValue({ available: true, model: 'test-model' })
    copilotChat.mockResolvedValue({
      answer: '已为你准备 3 条风险的「风险复核」提案，请确认后执行。',
      proposedAction: proposal(),
    })

    render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))
    await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())

    fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: '把这几条标记为已修复' } })
    fireEvent.click(screen.getByLabelText('copilot-send'))

    await waitFor(() => expect(screen.getByText('⚠ 将要执行：风险复核')).toBeTruthy())
    expect(screen.getByText('影响 3 条（上限 5）')).toBeTruthy()
    expect(screen.getByText('high lodash 原型污染漏洞')).toBeTruthy()
  })
})
