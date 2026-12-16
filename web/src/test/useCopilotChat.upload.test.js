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
 * 附件对话 hook 契约：
 * - send(text, file) 走 multipart streamCopilotChatUpload（不走 JSON stream，也不降级旧端点）；
 * - send(text) 不带文件时行为与改造前完全一致（streamCopilotChat + 旧端点降级）；
 * - 超限附件在客户端就被拒绝（不发请求、错误可读）；
 * - done 事件里的 proposedAction（scan.create.upload 提案）照常落到消息上。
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

function makeFile(name = 'app.zip', size = 8 * 1024 * 1024) {
  const file = new File([new ArrayBuffer(8)], name, { type: 'application/zip' })
  Object.defineProperty(file, 'size', { value: size })
  return file
}

describe('useCopilotChat · 附件发送', () => {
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

  it('带附件时走multipart上传并解析SSE，不调用JSON流与旧端点', async () => {
    streamCopilotChatUpload.mockImplementation(async (file, payload, onEvent) => {
      onEvent({ kind: 'phase', phase: 'thinking' })
      onEvent({ kind: 'answer_delta', text: '已收到附件，可以为其发起扫描提案。', final: true })
      onEvent({
        kind: 'done',
        conversationId: 41,
        model: 'test-model',
        attachment: { fileName: 'app.zip', size: 8388608, objectKey: 'uploads/scan_x/app.zip' },
      })
      return { ok: true }
    })

    const { result } = renderHook(() => useCopilotChat())
    await waitFor(() => expect(result.current.status.checked).toBe(true))

    let returned = null
    await act(async () => {
      returned = await result.current.send('评估一下这个包', makeFile())
    })

    expect(streamCopilotChatUpload).toHaveBeenCalledTimes(1)
    expect(streamCopilotChat).not.toHaveBeenCalled()
    expect(copilotChat).not.toHaveBeenCalled()
    const [file, payload] = streamCopilotChatUpload.mock.calls[0]
    expect(file.name).toBe('app.zip')
    expect(payload.question).toBe('评估一下这个包')

    expect(returned.streamed).toBe(true)
    expect(result.current.messages[0].attachment?.name).toBe('app.zip')
    expect(result.current.messages[1].content).toBe('已收到附件，可以为其发起扫描提案。')
    expect(result.current.messages[1].attachment?.objectKey).toBe('uploads/scan_x/app.zip')
    expect(result.current.conversationId).toBe(41)
    expect(result.current.sending).toBe(false)
  })

  it('带附件的流中断不降级旧JSON端点：消息回滚且错误可读', async () => {
    streamCopilotChatUpload.mockRejectedValue(new Error('附件发送失败'))
    copilotChat.mockResolvedValue({ answer: '不该被调用' })

    const { result } = renderHook(() => useCopilotChat())
    await waitFor(() => expect(result.current.status.checked).toBe(true))

    await act(async () => {
      await result.current.send('评估', makeFile())
    })

    expect(copilotChat).not.toHaveBeenCalled()
    expect(result.current.error).toContain('附件')
    // 消息回滚到只有用户气泡（附件消息保留，便于重试）
    expect(result.current.messages).toHaveLength(1)
    expect(result.current.messages[0].role).toBe('user')
    expect(result.current.sending).toBe(false)
  })

  it('超限附件在客户端被拒绝且不发请求', async () => {
    const { result } = renderHook(() => useCopilotChat())
    await waitFor(() => expect(result.current.status.checked).toBe(true))

    let returned = 'pending'
    await act(async () => {
      returned = await result.current.send('评估', makeFile('huge.zip', 201 * 1024 * 1024))
    })

    expect(returned).toBeNull()
    expect(streamCopilotChatUpload).not.toHaveBeenCalled()
    expect(result.current.error).toContain('200MB')
    expect(result.current.messages).toHaveLength(0)
  })

  it('带附件且done带proposedAction时提案照常落卡', async () => {
    streamCopilotChatUpload.mockImplementation(async (_file, _payload, onEvent) => {
      onEvent({ kind: 'answer_delta', text: '已准备提案，请确认。', final: true })
      onEvent({
        kind: 'done',
        conversationId: 42,
        model: 'm',
        proposedAction: {
          proposalId: 'up-1',
          actionId: 'scan.create.upload',
          actionName: '发起上传制品扫描',
          targetCount: 1,
          summary: '将基于上传制品「app.zip」(8.0 MB) 为项目「支付平台」发起扫描。',
        },
        attachment: { fileName: 'app.zip', size: 8388608, objectKey: 'uploads/scan_x/app.zip' },
      })
      return { ok: true }
    })

    const { result } = renderHook(() => useCopilotChat())
    await waitFor(() => expect(result.current.status.checked).toBe(true))

    await act(async () => {
      await result.current.send('为这个包发起扫描', makeFile())
    })

    expect(result.current.messages[1].proposedAction?.proposalId).toBe('up-1')
    expect(result.current.messages[1].proposedAction?.actionId).toBe('scan.create.upload')
  })
})

describe('useCopilotChat · 纯文字路径保持不变', () => {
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

  it('send(text)仍走JSON流并可降级旧端点', async () => {
    streamCopilotChat.mockImplementation(async (payload, onEvent) => {
      onEvent({ kind: 'answer_delta', text: '纯文字回答。', final: true })
      onEvent({ kind: 'done', conversationId: 43, model: 'm' })
      return { ok: true }
    })

    const { result } = renderHook(() => useCopilotChat())
    await waitFor(() => expect(result.current.status.checked).toBe(true))

    await act(async () => {
      await result.current.send('纯文字问题')
    })

    expect(streamCopilotChat).toHaveBeenCalledTimes(1)
    expect(streamCopilotChatUpload).not.toHaveBeenCalled()
    expect(result.current.messages[1].content).toBe('纯文字回答。')
    expect(result.current.messages[0].attachment).toBeUndefined()
  })
})
