import React from 'react'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import CopilotDrawer from '../components/CopilotDrawer'
import {
  copilotChat,
  getCopilotStatus,
  listCopilotConversations,
  streamCopilotChat,
  fetchProjects,
} from '../api/client'

/**
 * 抽屉（CopilotDrawer）的工作区 → 会话绑定契约（2026-12-18）：
 *
 * - 抽屉自带一份与 useCopilotChat 等价的发送逻辑（本次刻意不改它的状态机），
 *   但 payload 的资源绑定必须与页面同一口径：选了工作区 →
 *   `resourceType:'project'` + `resourceId: workspace`，覆盖页面级 none/'';
 * - 未选工作区 → 保持页面级 none/''（与既有契约测试一致）；
 * - 切换工作区即开新对话（绑定不可变），与切角色/切模式同一理由。
 */

vi.mock('../api/client', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    getCopilotStatus: vi.fn(),
    copilotChat: vi.fn(),
    listCopilotConversations: vi.fn(),
    streamCopilotChat: vi.fn(),
    fetchProjects: vi.fn(),
  }
})

const STATUS = { available: true, model: 'test-model' }

/** 打开抽屉并等 /status 与项目清单就绪。 */
async function openDrawer() {
  render(<CopilotDrawer />)
  fireEvent.click(screen.getByLabelText('copilot-open'))
  await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())
}

/** 选择工具栏工作区下拉里的指定项目（'' 即「不绑定」菜单项 testid 为 copilot-workspace-none）。 */
async function pickWorkspace(projectId) {
  const testId = projectId === '' ? 'copilot-workspace-none' : `copilot-workspace-${projectId}`
  const select = screen.getByTestId('copilot-workspace-select')
  fireEvent.mouseDown(select.querySelector('[role="combobox"]'))
  fireEvent.click(screen.getByTestId(testId))
}

async function sendQuestion(text) {
  fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: text } })
  fireEvent.click(screen.getByLabelText('copilot-send'))
}

describe('CopilotDrawer · 工作区绑定', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    window.localStorage.clear()
    getCopilotStatus.mockResolvedValue(STATUS)
    listCopilotConversations.mockResolvedValue([])
    fetchProjects.mockResolvedValue([
      { id: 3, name: '支付平台' },
      { id: 69, name: '数据安全风险评估' },
    ])
  })

  it('选了工作区后流式payload携带project资源绑定（覆盖页面级none）', async () => {
    streamCopilotChat.mockImplementation(async (payload, onEvent) => {
      onEvent({ kind: 'answer_delta', text: '好的。', final: true })
      onEvent({ kind: 'done', conversationId: 901, model: 'test-model' })
      return { answer: '好的。', conversationId: 901 }
    })

    await openDrawer()
    await waitFor(() => expect(fetchProjects).toHaveBeenCalled())
    await pickWorkspace(69)
    await sendQuestion('评估一下')

    await waitFor(() => expect(streamCopilotChat).toHaveBeenCalledTimes(1))
    const payload = streamCopilotChat.mock.calls[0][0]
    expect(payload.resourceType).toBe('project')
    expect(payload.resourceId).toBe('69')
    expect(payload.conversationId).toBeNull()
  })

  it('未选工作区时payload保持页面级none语义（既有契约不回归）', async () => {
    streamCopilotChat.mockImplementation(async (payload, onEvent) => {
      onEvent({ kind: 'answer_delta', text: '好。', final: true })
      onEvent({ kind: 'done', conversationId: 902, model: 'test-model' })
      return { answer: '好。', conversationId: 902 }
    })

    await openDrawer()
    await sendQuestion('通用问题')

    await waitFor(() => expect(streamCopilotChat).toHaveBeenCalledTimes(1))
    const payload = streamCopilotChat.mock.calls[0][0]
    expect(payload.resourceType).toBe('none')
    expect(payload.resourceId).toBe('')
  })

  it('切回「不绑定」后payload回到页面级资源语义', async () => {
    streamCopilotChat.mockImplementation(async (payload, onEvent) => {
      onEvent({ kind: 'answer_delta', text: '好。', final: true })
      onEvent({ kind: 'done', conversationId: 903, model: 'test-model' })
      return { answer: '好。', conversationId: 903 }
    })

    await openDrawer()
    await waitFor(() => expect(fetchProjects).toHaveBeenCalled())
    await pickWorkspace(69)
    await pickWorkspace('')
    await sendQuestion('解绑后再问')

    await waitFor(() => expect(streamCopilotChat).toHaveBeenCalledTimes(1))
    const payload = streamCopilotChat.mock.calls[0][0]
    expect(payload.resourceType).toBe('none')
    expect(payload.resourceId).toBe('')
  })

  it('切换工作区即开新对话：会话id被清空，绑定不可变', async () => {
    streamCopilotChat.mockImplementation(async (payload, onEvent) => {
      onEvent({ kind: 'answer_delta', text: 'ok', final: true })
      const id = payload.conversationId == null ? 910 : payload.conversationId + 1
      onEvent({ kind: 'done', conversationId: id, model: 'test-model' })
      return { answer: 'ok', conversationId: id }
    })

    await openDrawer()
    await waitFor(() => expect(fetchProjects).toHaveBeenCalled())
    await pickWorkspace(69)
    await sendQuestion('第一条')
    await waitFor(() => expect(streamCopilotChat).toHaveBeenCalledTimes(1))
    expect(streamCopilotChat.mock.calls[0][0].resourceId).toBe('69')

    // 第二问续聊同一会话
    await sendQuestion('第二条')
    await waitFor(() => expect(streamCopilotChat).toHaveBeenCalledTimes(2))
    expect(streamCopilotChat.mock.calls[1][0].conversationId).toBe(910)

    // 中途换工作区：开新对话（绑定不可变）
    await pickWorkspace(3)
    await sendQuestion('换项目后的第一条')
    await waitFor(() => expect(streamCopilotChat).toHaveBeenCalledTimes(3))
    const payload = streamCopilotChat.mock.calls[2][0]
    expect(payload.conversationId).toBeNull()
    expect(payload.resourceType).toBe('project')
    expect(payload.resourceId).toBe('3')
  })

  it('降级旧POST端点同样携带工作区绑定', async () => {
    streamCopilotChat.mockRejectedValue(new Error('stream broken'))
    copilotChat.mockResolvedValue({ answer: '降级回答。', conversationId: 920 })

    await openDrawer()
    await waitFor(() => expect(fetchProjects).toHaveBeenCalled())
    await pickWorkspace(69)
    await sendQuestion('降级一次')

    await waitFor(() => expect(copilotChat).toHaveBeenCalledTimes(1))
    const payload = copilotChat.mock.calls[0][0]
    expect(payload.resourceType).toBe('project')
    expect(payload.resourceId).toBe('69')
  })
})
