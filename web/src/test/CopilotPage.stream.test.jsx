import React from 'react'
import { MemoryRouter } from 'react-router-dom'
import { render, screen, waitFor, fireEvent, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import CopilotPage from '../pages/CopilotPage'
import {
  copilotChat,
  getCopilotConversation,
  getCopilotStatus,
  listCopilotActions,
  listCopilotConversations,
  streamCopilotChat,
} from '../api/client'

/**
 * 流式过程时间线的页面渲染：
 * - 流式期间：紧凑实时时间线（最新阶段高亮），答案随增量渲染；
 * - proposedAction 卡片只在 done 之后出现（流式期间不渲染）；
 * - 刷新后：持久化 process 时间线默认折叠、可展开。
 */

vi.mock('../api/client', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    getCopilotStatus: vi.fn(),
    copilotChat: vi.fn(),
    streamCopilotChat: vi.fn(),
    listCopilotConversations: vi.fn(),
    getCopilotConversation: vi.fn(),
    listCopilotActions: vi.fn(),
  }
})

const STATUS = { available: true, checked: true, model: 'test-model', actionsEnabled: true }

function renderPage() {
  return render(
    <MemoryRouter initialEntries={['/copilot']}>
      <CopilotPage />
    </MemoryRouter>,
  )
}

describe('AI 助手页 · 流式时间线', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    window.localStorage.clear()
    getCopilotStatus.mockResolvedValue(STATUS)
    listCopilotConversations.mockResolvedValue([])
    listCopilotActions.mockResolvedValue([])
  })

  afterEach(() => {
    delete window.matchMedia
    vi.unstubAllGlobals()
  })

  it('流式期间渲染实时时间线，最新工具阶段高亮，答案随增量出现', async () => {
    // 分阶段受控流：每个阶段等到 DOM 出现对应状态后再推进，锁住「实时渲染」契约
    streamCopilotChat.mockImplementation(async (payload, onEvent) => {
      onEvent({ kind: 'phase', phase: 'thinking' })
      await waitFor(() => expect(screen.getByTestId('copilot-live-timeline')).toBeTruthy())
      onEvent({ kind: 'tool_call', tool: 'findings.stats', args: { projectId: 3 } })
      await waitFor(() => expect(screen.getByText(/调用工具 findings\.stats/)).toBeTruthy())
      onEvent({
        kind: 'tool_result',
        tool: 'findings.stats',
        ok: true,
        rows: 522,
        durationMs: 210,
      })
      await waitFor(() => expect(screen.getByText(/工具完成 · 522 条 · 210ms/)).toBeTruthy())
      // 最新条目带高亮标记
      const timeline = screen.getByTestId('copilot-live-timeline')
      expect(within(timeline).getAllByTestId('copilot-timeline-entry').length).toBeGreaterThanOrEqual(2)
      expect(within(timeline).getByTestId('copilot-timeline-current')).toBeTruthy()
      // 答案随增量渲染
      onEvent({ kind: 'answer_delta', text: '项目共 522 条风险。', final: true })
      await waitFor(() => expect(screen.getByText(/项目共 522 条风险/)).toBeTruthy())
      onEvent({ kind: 'done', conversationId: 21, model: 'test-model' })
      return { answer: '项目共 522 条风险。', conversationId: 21 }
    })

    renderPage()
    await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())

    fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: '有几个风险' } })
    fireEvent.click(screen.getByLabelText('copilot-send'))

    // done 后流式时间线让位于最终消息形态，不再显示"正在思考"
    await waitFor(() => expect(screen.queryByTestId('copilot-live-timeline')).toBeNull())
    expect(screen.queryByText(/正在基于当前数据思考/)).toBeNull()
    expect(screen.getByText(/项目共 522 条风险/)).toBeTruthy()
  })

  it('done之后才渲染proposedAction卡片（流式期间不出现）', async () => {
    streamCopilotChat.mockImplementation(async (payload, onEvent) => {
      onEvent({ kind: 'tool_call', tool: 'finding.review', args: { findingIds: [7] } })
      onEvent({ kind: 'answer_delta', text: '已准备提案。', final: true })
      onEvent({
        kind: 'done',
        conversationId: 23,
        proposedAction: { proposalId: 'p1', actionName: '风险复核', targetCount: 1 },
      })
      return {
        answer: '已准备提案。',
        conversationId: 23,
        proposedAction: { proposalId: 'p1', actionName: '风险复核', targetCount: 1 },
      }
    })

    renderPage()
    await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())

    fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: '复核第7条' } })
    fireEvent.click(screen.getByLabelText('copilot-send'))

    await waitFor(() => expect(screen.getByTestId('copilot-action-card')).toBeTruthy())
    expect(screen.getByText(/将要执行：风险复核/)).toBeTruthy()
    // 卡片只出现一次（内联在消息上，不在待确认区重复）
    expect(screen.getAllByTestId('copilot-action-card').length).toBe(1)
  })

  it('刷新后持久化的process时间线默认折叠、可展开', async () => {
    listCopilotConversations.mockResolvedValue([
      { id: 12, title: '这个风险怎么修？', messageCount: 2, updatedAt: new Date().toISOString() },
    ])
    getCopilotConversation.mockResolvedValue({
      id: 12,
      messages: [
        { id: 1, role: 'user', content: '这个风险怎么修？' },
        {
          id: 2,
          role: 'assistant',
          content: '建议升级后复测。',
          process: [
            { t: 't1', kind: 'thinking' },
            { t: 't2', kind: 'tool_call', tool: 'findings.stats', summary: 'projectId=3' },
            { t: 't3', kind: 'tool_result', tool: 'findings.stats', ok: true, rows: 522, durationMs: 210 },
            { t: 't4', kind: 'answer' },
          ],
          durationMs: 1234,
        },
      ],
    })

    renderPage()
    await waitFor(() => expect(screen.getByLabelText('copilot-conversation-12')).toBeTruthy())
    fireEvent.click(screen.getByLabelText('copilot-conversation-12'))
    await waitFor(() => expect(screen.getByText(/建议升级后复测/)).toBeTruthy())

    // 折叠条存在：显示条数与总耗时
    const toggle = screen.getByTestId('copilot-process-toggle-2')
    expect(toggle.textContent).toContain('4')
    expect(toggle.textContent).toContain('1.2s')
    // 展开后条目可见
    fireEvent.click(toggle)
    await waitFor(() => expect(screen.getByTestId('copilot-process-list-2')).toBeTruthy())
    expect(screen.getByText(/调用工具 findings\.stats/)).toBeTruthy()
    expect(screen.getByText(/工具完成 · 522 条 · 210ms/)).toBeTruthy()
    // 再次点击收起
    fireEvent.click(toggle)
    await waitFor(() => expect(screen.queryByTestId('copilot-process-list-2')).toBeNull())
  })

  it('旧消息没有process时不渲染折叠条', async () => {
    listCopilotConversations.mockResolvedValue([
      { id: 13, title: '旧会话', messageCount: 1, updatedAt: new Date().toISOString() },
    ])
    getCopilotConversation.mockResolvedValue({
      id: 13,
      messages: [{ id: 2, role: 'assistant', content: '旧回答' }],
    })

    renderPage()
    await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())
    fireEvent.click(screen.getByLabelText('copilot-conversation-13'))
    await waitFor(() => expect(screen.getByText('旧回答')).toBeTruthy())

    expect(screen.queryByTestId(/copilot-process-toggle/)).toBeNull()
  })

  it('流式失败降级到旧端点：内容保留且错误提示可见', async () => {
    streamCopilotChat.mockImplementation(async (payload, onEvent) => {
      onEvent({ kind: 'tool_result', tool: 'findings.stats', ok: true, rows: 3, durationMs: 5 })
      throw new Error('stream broken')
    })
    copilotChat.mockResolvedValue({
      answer: '旧端点的完整回答。',
      conversationId: 30,
      toolCalls: [{ tool: 'findings.stats', ok: true, rows: 3 }],
    })

    renderPage()
    await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())

    fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: '降级' } })
    fireEvent.click(screen.getByLabelText('copilot-send'))

    await waitFor(() => expect(copilotChat).toHaveBeenCalledTimes(1))
    await waitFor(() => expect(screen.getByText(/旧端点的完整回答/)).toBeTruthy())
    expect(screen.getByText(/流式/)).toBeTruthy()
  })
})
