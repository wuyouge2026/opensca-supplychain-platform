import { renderHook, act, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { useCopilotChat } from '../hooks/useCopilotChat'
import {
  copilotChat,
  getCopilotStatus,
  listCopilotActions,
  listCopilotConversations,
  streamCopilotChat,
  streamCopilotChatUpload,
} from '../api/client'

/**
 * 工作区 → 会话绑定（2026-12-18）的 hook 契约：
 *
 * - `send()` 在选了工作区时，payload 必须携带 `resourceType:'project'` +
 *   `resourceId: workspace`（**覆盖**页面级 none/''——此前只发页面级值，
 *   会话永远落库为 none，绑定纯装饰）；
 * - 未选工作区（''）时保持页面级值（行为与改造前一致）；
 * - 绑定对单条会话**不可变**：切换工作区即开新对话（selectWorkspace 清空
 *   conversationId），下一条消息以新绑定开新会话，绝不把旧会话改绑到新项目；
 * - 历史列表在工作区过滤下只拉当前绑定项目的会话（过滤器映射为
 *   resourceType/resourceId 查询参数）。
 */

vi.mock('../api/client', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    getCopilotStatus: vi.fn(),
    copilotChat: vi.fn(),
    streamCopilotChat: vi.fn(),
    streamCopilotChatUpload: vi.fn(),
    listCopilotConversations: vi.fn(),
    listCopilotActions: vi.fn(),
  }
})

const STATUS = { available: true, checked: true, model: 'test-model', actionsEnabled: true }

/** 断言 streamCopilotChat 最近一次收到的 payload 的资源绑定三字段。 */
function lastStreamPayload() {
  expect(streamCopilotChat).toHaveBeenCalled()
  return streamCopilotChat.mock.calls.at(-1)[0]
}

describe('useCopilotChat · 工作区绑定', () => {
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

  it('选择工作区后send的payload携带project资源绑定', async () => {
    streamCopilotChat.mockImplementation(async (payload, onEvent) => {
      onEvent({ kind: 'answer_delta', text: '好的。', final: true })
      onEvent({ kind: 'done', conversationId: 501, model: 'm' })
      return { answer: '好的。', conversationId: 501 }
    })

    const { result } = renderHook(() => useCopilotChat())
    await waitFor(() => expect(result.current.status.checked).toBe(true))

    await act(async () => {
      result.current.selectWorkspace('69')
    })
    await act(async () => {
      await result.current.send('评估一下这个项目')
    })

    const payload = lastStreamPayload()
    expect(payload.resourceType).toBe('project')
    expect(payload.resourceId).toBe('69')
    expect(payload.conversationId).toBeNull()
    expect(result.current.conversationId).toBe(501)
  })

  it('未选工作区时send保持页面级none语义', async () => {
    streamCopilotChat.mockImplementation(async (payload, onEvent) => {
      onEvent({ kind: 'answer_delta', text: '好。', final: true })
      onEvent({ kind: 'done', conversationId: 502, model: 'm' })
      return { answer: '好。', conversationId: 502 }
    })

    const { result } = renderHook(() => useCopilotChat())
    await waitFor(() => expect(result.current.status.checked).toBe(true))

    await act(async () => {
      await result.current.send('通用问题')
    })

    const payload = lastStreamPayload()
    expect(payload.resourceType).toBe('none')
    expect(payload.resourceId).toBe('')
  })

  it('切回「不绑定」后send回到页面级资源语义', async () => {
    streamCopilotChat.mockImplementation(async (payload, onEvent) => {
      onEvent({ kind: 'answer_delta', text: '好。', final: true })
      onEvent({ kind: 'done', conversationId: 503, model: 'm' })
      return { answer: '好。', conversationId: 503 }
    })

    const { result } = renderHook(() => useCopilotChat())
    await waitFor(() => expect(result.current.status.checked).toBe(true))

    await act(async () => {
      result.current.selectWorkspace('7')
    })
    await act(async () => {
      result.current.selectWorkspace('')
    })
    await act(async () => {
      await result.current.send('解绑后再问')
    })

    const payload = lastStreamPayload()
    expect(payload.resourceType).toBe('none')
    expect(payload.resourceId).toBe('')
  })

  it('附件路径同样携带工作区绑定', async () => {
    streamCopilotChatUpload.mockImplementation(async (file, payload, onEvent) => {
      onEvent({ kind: 'answer_delta', text: '收到。', final: true })
      onEvent({ kind: 'done', conversationId: 504, model: 'm' })
      return { answer: '收到。', conversationId: 504 }
    })
    const file = new File([new ArrayBuffer(8)], 'app.zip', { type: 'application/zip' })
    Object.defineProperty(file, 'size', { value: 8 * 1024 * 1024 })

    const { result } = renderHook(() => useCopilotChat())
    await waitFor(() => expect(result.current.status.checked).toBe(true))
    await act(async () => {
      result.current.selectWorkspace('69')
    })
    await act(async () => {
      await result.current.send('看下这个制品', file)
    })

    const payload = streamCopilotChatUpload.mock.calls.at(-1)[1]
    expect(payload.resourceType).toBe('project')
    expect(payload.resourceId).toBe('69')
  })

  it('降级旧POST端点也携带工作区绑定', async () => {
    streamCopilotChat.mockRejectedValue(new Error('stream broken'))
    copilotChat.mockResolvedValue({ answer: '降级回答。', conversationId: 505 })

    const { result } = renderHook(() => useCopilotChat())
    await waitFor(() => expect(result.current.status.checked).toBe(true))
    await act(async () => {
      result.current.selectWorkspace('69')
    })
    await act(async () => {
      await result.current.send('降级一次')
    })

    expect(copilotChat).toHaveBeenCalled()
    const payload = copilotChat.mock.calls.at(-1)[0]
    expect(payload.resourceType).toBe('project')
    expect(payload.resourceId).toBe('69')
  })

  it('续聊同一会话时payload携带会话id且绑定不随工作区选择漂移', async () => {
    streamCopilotChat.mockImplementation(async (payload, onEvent) => {
      onEvent({ kind: 'answer_delta', text: 'ok', final: true })
      onEvent({ kind: 'done', conversationId: payload.conversationId ?? 506, model: 'm' })
      return { answer: 'ok', conversationId: payload.conversationId ?? 506 }
    })

    const { result } = renderHook(() => useCopilotChat())
    await waitFor(() => expect(result.current.status.checked).toBe(true))
    await act(async () => {
      result.current.selectWorkspace('69')
    })
    await act(async () => {
      await result.current.send('第一条')
    })
    const firstId = result.current.conversationId
    expect(firstId).toBe(506)

    await act(async () => {
      await result.current.send('续聊第二条')
    })

    const payload = lastStreamPayload()
    expect(payload.conversationId).toBe(506)
    // 绑定保持创建时的口径：工作区未变，绑定不变
    expect(payload.resourceType).toBe('project')
    expect(payload.resourceId).toBe('69')
  })

  it('会话进行中切换工作区即开新对话（绑定不可变）', async () => {
    let nextId = 700
    streamCopilotChat.mockImplementation(async (payload, onEvent) => {
      onEvent({ kind: 'answer_delta', text: 'ok', final: true })
      const id = payload.conversationId == null ? (nextId += 1) : payload.conversationId
      onEvent({ kind: 'done', conversationId: id, model: 'm' })
      return { answer: 'ok', conversationId: id }
    })

    const { result } = renderHook(() => useCopilotChat())
    await waitFor(() => expect(result.current.status.checked).toBe(true))
    await act(async () => {
      result.current.selectWorkspace('69')
    })
    await act(async () => {
      await result.current.send('绑定 69 的第一条')
    })
    const firstConversationId = result.current.conversationId
    expect(firstConversationId).toBe(701)

    // 中途换工作区：selectWorkspace 必须清空会话（开新对话），消息清空
    await act(async () => {
      result.current.selectWorkspace('77')
    })
    expect(result.current.conversationId).toBeNull()
    expect(result.current.messages).toEqual([])

    // 下一条消息：绑定到新项目 77，且是新会话（conversationId null → 服务端新建）
    await act(async () => {
      await result.current.send('绑定 77 的第一条')
    })
    const payload = lastStreamPayload()
    expect(payload.conversationId).toBeNull()
    expect(payload.resourceType).toBe('project')
    expect(payload.resourceId).toBe('77')
    // 服务端返回的是一条新会话，而不是旧会话 701
    expect(result.current.conversationId).toBe(702)
    expect(result.current.conversationId).not.toBe(firstConversationId)
  })

  it('历史列表随工作区过滤刷新为绑定过滤请求', async () => {
    const { result } = renderHook(() => useCopilotChat())
    await waitFor(() => expect(result.current.status.checked).toBe(true))

    await act(async () => {
      result.current.selectWorkspace('69')
    })

    await waitFor(() => {
      expect(listCopilotConversations).toHaveBeenLastCalledWith(
        30, { resourceType: 'project', resourceId: '69' },
      )
    })
    expect(result.current.workspaceFilter).toBe('69')
  })

  it('历史列表在未选工作区时不带绑定过滤', async () => {
    const { result } = renderHook(() => useCopilotChat())
    await waitFor(() => expect(result.current.status.checked).toBe(true))
    await waitFor(() => {
      expect(listCopilotConversations).toHaveBeenLastCalledWith(30, {})
    })
    expect(result.current.workspaceFilter).toBe('')
  })
})
