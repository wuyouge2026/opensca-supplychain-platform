import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  CHAT_ATTACHMENT_ACCEPT,
  requireAttachmentSizeWithinLimit,
  streamCopilotChatUpload,
} from '../api/copilotStream'

/**
 * 附件对话客户端（multipart /chat/upload）的契约：
 * - 200MB 预检：超限给可读错误（带当前大小），不发起网络请求；
 * - multipart 请求：FormData 带 file + meta（meta 为 ChatRequest 同构 JSON + attachmentExpected），
 *   不手动设 Content-Type（浏览器自动生成 multipart boundary）；
 * - SSE 解析与 JSON 流共用同一 parseSseStream（契约不分叉）。
 */

function sseResponse(chunks) {
  let index = 0
  const encoder = new TextEncoder()
  return {
    ok: true,
    status: 200,
    headers: new Headers({ 'Content-Type': 'text/event-stream' }),
    body: {
      getReader() {
        return {
          read() {
            if (index < chunks.length) {
              const value = encoder.encode(chunks[index])
              index += 1
              return Promise.resolve({ done: false, value })
            }
            return Promise.resolve({ done: true, value: undefined })
          },
          releaseLock() {},
        }
      },
    },
  }
}

function makeFile(sizeBytes, name = 'app.zip') {
  // 不真的分配 200MB 内存：jsdom 的 File 支持给定 size 的空内容
  return new File([new ArrayBuffer(8)], name, { type: 'application/zip' })
}

describe('requireAttachmentSizeWithinLimit', () => {
  it('超过200MB时抛出带上限与当前大小的可读错误', () => {
    const huge = makeFile(0)
    Object.defineProperty(huge, 'size', { value: 201 * 1024 * 1024 })
    expect(() => requireAttachmentSizeWithinLimit(huge)).toThrowError(/200MB/)
    expect(() => requireAttachmentSizeWithinLimit(huge)).toThrowError(/201\.0 MB/)
  })

  it('未超限时不抛错', () => {
    const file = makeFile(0)
    Object.defineProperty(file, 'size', { value: 8 * 1024 * 1024 })
    expect(() => requireAttachmentSizeWithinLimit(file)).not.toThrow()
  })

  it('accept提示覆盖扫描制品与图片扩展名', () => {
    expect(CHAT_ATTACHMENT_ACCEPT).toContain('.zip')
    expect(CHAT_ATTACHMENT_ACCEPT).toContain('.jar')
    expect(CHAT_ATTACHMENT_ACCEPT).toContain('.tar.gz')
    expect(CHAT_ATTACHMENT_ACCEPT).toContain('.png')
    expect(CHAT_ATTACHMENT_ACCEPT).toContain('.jpg')
  })
})

describe('streamCopilotChatUpload', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    window.localStorage.removeItem('token')
    window.localStorage.removeItem('activeCustomerId')
  })

  it('以multipart POST /chat/upload发送file与meta并解析SSE', async () => {
    const calls = []
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
      calls.push({ url, init })
      return sseResponse(['data: {"kind":"done","conversationId":3,"attachment":{"fileName":"app.zip","size":2,"objectKey":"uploads/x/app.zip"}}\n\n'])
    })
    window.localStorage.setItem('token', 'tok-9')
    window.localStorage.setItem('activeCustomerId', '7')

    const events = []
    const file = makeFile(2, 'app.zip')
    const response = await streamCopilotChatUpload(
      file,
      { question: '评估一下这个包', page: '/copilot', agentId: 'scan' },
      (event) => events.push(event),
    )

    expect(response.ok).toBe(true)
    expect(calls).toHaveLength(1)
    expect(calls[0].url).toBe('/api/ai/copilot/chat/upload')
    expect(calls[0].init.method).toBe('POST')
    expect(calls[0].init.headers.Authorization).toBe('Bearer tok-9')
    expect(calls[0].init.headers['X-OpenSCA-Customer-Id']).toBe('7')
    expect(calls[0].init.body).toBeInstanceOf(FormData)
    const form = calls[0].init.body
    expect(form.get('file')).toBe(file)
    const meta = JSON.parse(form.get('meta'))
    expect(meta.question).toBe('评估一下这个包')
    expect(meta.agentId).toBe('scan')
    expect(meta.attachmentExpected).toBe(true)
    // SSE 事件与 JSON 流同构：done 事件带附件回执
    expect(events).toHaveLength(1)
    expect(events[0].kind).toBe('done')
    expect(events[0].attachment?.objectKey).toBe('uploads/x/app.zip')
  })

  it('流中断时错误上抛（附件路径无JSON降级，由调用方处理）', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue({
      ok: false,
      status: 413,
      headers: new Headers(),
      body: null,
      text: async () => '附件超限',
    })
    const file = makeFile(2)
    await expect(
      streamCopilotChatUpload(file, { question: 'x' }, () => {}),
    ).rejects.toMatchObject({ status: 413 })
  })
})
