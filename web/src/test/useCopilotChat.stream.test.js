import { renderHook, act, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { useCopilotChat } from '../hooks/useCopilotChat'
import {
  copilotChat,
  getCopilotConversation,
  getCopilotStatus,
  listCopilotActions,
  listCopilotConversations,
  streamCopilotChat,
} from '../api/client'

/**
 * 流式对话 hook（useCopilotChat）的契约：
 * - 发送走 SSE（streamCopilotChat），phase/tool_call/tool_result 实时进 timeline；
 * - answer_delta 实时改写 assistant 气泡；done 落 proposedAction 并关闭 streaming；
 * - 流中断时保留已到达内容、降级调用旧 POST /chat，错误提示可见；
 * - 降级路径与旧响应形状完全兼容（timeline 兜底为 []）。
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

describe('useCopilotChat · 流式发送', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    window.localStorage.clear()
    getCopilotStatus.mockResolvedValue(STATUS)
    listCopilotConversations.mockResolvedValue([])
    listCopilotActions.mockResolvedValue([])
  })

  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('流式事件实时构建timeline并渲染answer，done后streaming关闭', async () => {
    streamCopilotChat.mockImplementation(async (payload, onEvent) => {
      onEvent({ kind: 'phase', phase: 'thinking' })
      onEvent({ kind: 'tool_call', tool: 'findings.stats', args: { projectId: 3 } })
      onEvent({ kind: 'tool_result', tool: 'findings.stats', ok: true, rows: 522, durationMs: 210 })
      onEvent({ kind: 'answer_delta', text: '共 522 条风险。', final: true })
      onEvent({
        kind: 'done',
        conversationId: 21,
        model: 'test-model',
        toolCalls: [{ tool: 'findings.stats', ok: true, rows: 522 }],
      })
      return { answer: '共 522 条风险。', conversationId: 21 }
    })

    const { result } = renderHook(() => useCopilotChat())
    await waitFor(() => expect(result.current.status.checked).toBe(true))

    let streamed = false
    await act(async () => {
      const data = await result.current.send('有几个风险？')
      streamed = Boolean(data?.streamed)
    })

    expect(streamed).toBe(true)
    expect(streamCopilotChat).toHaveBeenCalledTimes(1)

    const assistant = result.current.messages[1]
    expect(assistant.role).toBe('assistant')
    expect(assistant.content).toBe('共 522 条风险。')
    expect(assistant.streaming).toBe(false)
    expect(assistant.timeline.map((item) => item.kind)).toEqual([
      'phase', 'tool_call', 'tool_result', 'answer_delta',
    ])
    expect(assistant.timeline[1].tool).toBe('findings.stats')
    expect(assistant.timeline[2].rows).toBe(522)
    expect(assistant.proposedAction).toBeNull()
    expect(result.current.conversationId).toBe(21)
    expect(result.current.sending).toBe(false)
  })

  it('answer_delta按到达顺序拼接为最终答案', async () => {
    streamCopilotChat.mockImplementation(async (payload, onEvent) => {
      onEvent({ kind: 'answer_delta', text: '第一段，' })
      onEvent({ kind: 'answer_delta', text: '第二段。' })
      onEvent({ kind: 'done', conversationId: 22, model: 'm' })
      return { answer: '第一段，第二段。', conversationId: 22 }
    })

    const { result } = renderHook(() => useCopilotChat())
    await waitFor(() => expect(result.current.status.checked).toBe(true))

    await act(async () => {
      await result.current.send('分段回答')
    })

    expect(result.current.messages[1].content).toBe('第一段，第二段。')
    // 过程时间线保留原始增量序列
    expect(result.current.messages[1].timeline.filter((e) => e.kind === 'answer_delta').length).toBe(2)
  })

  it('proposedAction只在done时落到消息上', async () => {
    streamCopilotChat.mockImplementation(async (payload, onEvent) => {
      onEvent({ kind: 'tool_call', tool: 'finding.review', args: { findingIds: [7] } })
      onEvent({ kind: 'answer_delta', text: '已准备提案，请确认。', final: true })
      onEvent({
        kind: 'done',
        conversationId: 23,
        model: 'm',
        proposedAction: { proposalId: 'p1', actionName: '风险复核', targetCount: 1 },
      })
      return {
        answer: '已准备提案，请确认。',
        conversationId: 23,
        proposedAction: { proposalId: 'p1', actionName: '风险复核', targetCount: 1 },
      }
    })

    const { result } = renderHook(() => useCopilotChat())
    await waitFor(() => expect(result.current.status.checked).toBe(true))

    await act(async () => {
      await result.current.send('复核第 7 条')
    })

    const assistant = result.current.messages[1]
    expect(assistant.proposedAction?.proposalId).toBe('p1')
    // done 之前不挂卡片：timeline 里没有 proposedAction 字段
    expect(assistant.timeline.every((item) => !('proposedAction' in item))).toBe(true)
  })

  it('流中断时降级调用旧POST并保留已到达内容与错误提示', async () => {
    streamCopilotChat.mockImplementation(async (payload, onEvent) => {
      onEvent({ kind: 'tool_call', tool: 'findings.stats', args: {} })
      onEvent({ kind: 'tool_result', tool: 'findings.stats', ok: true, rows: 3 })
      throw new Error('stream broken')
    })
    copilotChat.mockResolvedValue({
      answer: '旧端点的完整回答。',
      conversationId: 30,
      toolCalls: [{ tool: 'findings.stats', ok: true, rows: 3 }],
    })

    const { result } = renderHook(() => useCopilotChat())
    await waitFor(() => expect(result.current.status.checked).toBe(true))

    await act(async () => {
      await result.current.send('降级一次')
    })

    expect(copilotChat).toHaveBeenCalledTimes(1)
    expect(copilotChat.mock.calls[0][0].question).toBe('降级一次')
    const assistant = result.current.messages[1]
    expect(assistant.content).toBe('旧端点的完整回答。')
    expect(assistant.timeline.map((item) => item.kind)).toEqual(['tool_call', 'tool_result'])
    expect(result.current.error).toContain('流式')
    expect(result.current.sending).toBe(false)
  })

  it('降级响应没有timeline字段时兜底为空数组', async () => {
    streamCopilotChat.mockRejectedValue(new Error('stream broken'))
    copilotChat.mockResolvedValue({ answer: 'ok', conversationId: 31 })

    const { result } = renderHook(() => useCopilotChat())
    await waitFor(() => expect(result.current.status.checked).toBe(true))

    await act(async () => {
      await result.current.send('旧形状')
    })

    expect(result.current.messages[1].timeline).toEqual([])
    expect(result.current.messages[1].streaming).toBe(false)
  })

  it('done事件里的process数组被采纳为最终timeline（服务端封顶后口径）', async () => {
    streamCopilotChat.mockImplementation(async (payload, onEvent) => {
      onEvent({ kind: 'phase', phase: 'thinking' })
      onEvent({
        kind: 'done',
        conversationId: 40,
        model: 'm',
        process: [{ t: 't1', kind: 'thinking' }, { t: 't2', kind: 'answer' }],
      })
      return { answer: 'ok', conversationId: 40, process: [{ t: 't1', kind: 'thinking' }] }
    })

    const { result } = renderHook(() => useCopilotChat())
    await waitFor(() => expect(result.current.status.checked).toBe(true))

    await act(async () => {
      await result.current.send('收口')
    })

    expect(result.current.messages[1].timeline.map((item) => item.kind)).toEqual([
      'thinking', 'answer',
    ])
  })
})

describe('useCopilotChat · 持久化时间线回放', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    window.localStorage.clear()
    getCopilotStatus.mockResolvedValue(STATUS)
    listCopilotConversations.mockResolvedValue([])
    listCopilotActions.mockResolvedValue([])
  })

  it('打开历史会话时assistant消息带服务端process时间线', async () => {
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
          ],
          durationMs: 1234,
        },
      ],
    })

    const { result } = renderHook(() => useCopilotChat())
    await waitFor(() => expect(result.current.status.checked).toBe(true))

    await act(async () => {
      await result.current.openConversation(12)
    })

    const assistant = result.current.messages[1]
    expect(assistant.timeline).toHaveLength(3)
    expect(assistant.timeline[2]).toMatchObject({ kind: 'tool_result', rows: 522, durationMs: 210 })
    expect(assistant.durationMs).toBe(1234)
    // 旧消息没有 process：时间线为空数组而不是 undefined
  })

  it('旧assistant消息没有process时timeline兜底为空数组', async () => {
    getCopilotConversation.mockResolvedValue({
      id: 13,
      messages: [{ id: 2, role: 'assistant', content: '旧回答' }],
    })

    const { result } = renderHook(() => useCopilotChat())
    await waitFor(() => expect(result.current.status.checked).toBe(true))

    await act(async () => {
      await result.current.openConversation(13)
    })

    expect(result.current.messages[0].timeline).toEqual([])
  })
})
