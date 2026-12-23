import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { parseSseStream } from '../api/copilotStream'
import { streamCopilotChat } from '../api/copilotStream'

/**
 * SSE 流式解析（`POST /api/ai/copilot/chat/stream`）。
 *
 * 锁定三条契约：
 * 1. `data: {json}` 行逐条解析，多事件按序产出（timeline + answer 增量）；
 * 2. `event:` 行与空行只是 SSE 帧的排版，不产生额外事件；
 * 3. 流中断（读错误）时：已收到的事件照常交付，错误向上传递由调用方降级。
 */

/** ReadableStream 伪实现：把一段文本按块喂给 reader。 */
function sseResponse(chunks, { failAfter = null } = {}) {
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
            if (failAfter !== null && index >= failAfter) {
              return Promise.reject(new Error('stream broken'))
            }
            if (index < chunks.length) {
              const value = encoder.encode(chunks[index])
              index += 1
              return Promise.resolve({ done: false, value })
            }
            return Promise.resolve({ done: true, value: undefined })
          },
          releaseLock() {},
          cancel() {
            return Promise.resolve()
          },
        }
      },
    },
  }
}

describe('parseSseStream', () => {
  it('多个事件按序解析为事件列表', async () => {
    const events = []
    const response = sseResponse([
      'data: {"kind":"phase","phase":"thinking"}\n\n',
      'data: {"kind":"tool_call","tool":"findings.stats","args":{"projectId":3}}\n\n',
      'data: {"kind":"tool_result","tool":"findings.stats","ok":true,"rows":522,"durationMs":210}\n\n',
      'data: {"kind":"answer_delta","text":"该项目共 522 条","final":false}\n\n',
      'data: {"kind":"done","conversationId":9,"model":"test-model"}\n\n',
    ])
    await parseSseStream(response, (event) => events.push(event))

    expect(events.map((item) => item.kind)).toEqual([
      'phase', 'tool_call', 'tool_result', 'answer_delta', 'done',
    ])
    expect(events[1].tool).toBe('findings.stats')
    expect(events[2].rows).toBe(522)
    expect(events[3].text).toBe('该项目共 522 条')
    expect(events[4].conversationId).toBe(9)
  })

  it('跨块到达的事件被缓冲拼接，event行与注释不产生事件', async () => {
    const events = []
    const response = sseResponse([
      'event: tool_call\n',
      'data: {"kind":"tool_call",',
      '"tool":"scan.diagnose"}\n\ndata: {"kind":"done","conversation',
      'Id":3}\n\n:keep-alive\n\n',
    ])
    await parseSseStream(response, (event) => events.push(event))

    expect(events).toEqual([
      { kind: 'tool_call', tool: 'scan.diagnose' },
      { kind: 'done', conversationId: 3 },
    ])
  })

  it('非JSON的data行被跳过而不炸解析器', async () => {
    const events = []
    const response = sseResponse(['data: not-json\n\n', 'data: {"kind":"done"}\n\n'])
    await parseSseStream(response, (event) => events.push(event))
    expect(events).toEqual([{ kind: 'done' }])
  })

  it('响应非2xx时抛出带状态码的错误', async () => {
    const response = {
      ok: false,
      status: 503,
      headers: new Headers(),
      body: null,
      text: async () => 'AI 大模型未启用',
    }
    await expect(parseSseStream(response, () => {})).rejects.toMatchObject({ status: 503 })
  })
})

describe('streamCopilotChat', () => {
  beforeEach(() => {
    vi.restoreAllMocks()
    window.localStorage.setItem('token', 'tok-1')
    window.localStorage.setItem('activeCustomerId', '7')
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    window.localStorage.removeItem('token')
    window.localStorage.removeItem('activeCustomerId')
  })

  it('fetch POST /stream 并携带同一payload与Bearer令牌', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      sseResponse(['data: {"kind":"done","conversationId":1}\n\n']),
    )
    await streamCopilotChat({ question: '你好' }, () => {})

    expect(fetchSpy).toHaveBeenCalledTimes(1)
    const [url, init] = fetchSpy.mock.calls[0]
    expect(url).toBe('/api/ai/copilot/chat/stream')
    expect(init.method).toBe('POST')
    expect(init.headers.Authorization).toBe('Bearer tok-1')
    expect(init.headers['X-OpenSCA-Customer-Id']).toBe('7')
    expect(JSON.parse(init.body).question).toBe('你好')
  })

  it('流中断时已交付的事件保留且错误上抛（调用方据此降级）', async () => {
    const seen = []
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      sseResponse(
        ['data: {"kind":"phase","phase":"thinking"}\n\n', 'data: {"kind":"tool_call","tool":"x"}\n\n'],
        { failAfter: 2 },
      ),
    )

    await expect(
      streamCopilotChat({ question: 'q' }, (event) => seen.push(event)),
    ).rejects.toThrow('stream broken')

    // 中断前收到的事件已经交付给回调（前端渲染"已到达"的部分）
    expect(seen.map((item) => item.kind)).toEqual(['phase', 'tool_call'])
  })
})
