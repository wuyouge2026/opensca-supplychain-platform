/**
 * Copilot SSE 流式客户端（`POST /api/ai/copilot/chat/stream`）。
 *
 * 为什么用 fetch + ReadableStream 而不是 EventSource：
 * - 需要 POST 请求体（与 /chat 同构的 payload：page/resourceType/resourceId/conversationId/question/agentId）；
 * - 需要 Bearer 头（EventSource 无法自定义请求头，只能走 cookie）；
 * - 需要更长的读超时（LLM 往返可达数十秒，axios 的 30s 超时会掐断正常长回答）。
 *
 * 事件帧：`event: <kind>\n` + `data: {json}\n` + 空行；前端按 data 里的 `kind` 分派，
 * 不依赖 event 行。解析是**行缓冲**的：跨块到达的事件会被拼齐后再解析，
 * 非 JSON 的 data 行（如网关注释）静默跳过，绝不让一段坏帧炸掉整条流。
 */

/** SSE 事件载荷的解析规则：只接受 data 行，逐行缓冲拼接。 */
export async function parseSseStream(response, onEvent) {
  if (!response.ok || !response.body) {
    let detail = ''
    try {
      detail = await response.text()
    } catch {
      // 正文读不到就只用状态码说话
    }
    const error = new Error(detail || `流式接口返回 ${response.status}`)
    error.status = response.status
    throw error
  }
  const reader = response.body.getReader()
  const decoder = new TextDecoder()
  let buffer = ''
  try {
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      buffer += decoder.decode(value, { stream: true })
      // 按 SSE 帧切分（空行结束）；最后一段可能是半帧，留到下一块
      const frames = buffer.split('\n\n')
      buffer = frames.pop() || ''
      for (const frame of frames) {
        const event = parseFrame(frame)
        if (event) onEvent(event)
      }
    }
    // 收尾残帧：正常流以空行结尾，这里只是兜底
    const tail = parseFrame(buffer)
    if (tail) onEvent(tail)
  } finally {
    try {
      reader.releaseLock()
    } catch {
      // reader 已被取消/释放时忽略
    }
  }
}

/** 解析单个 SSE 帧：`data:` 行拼接成一个 JSON；没有合法 data 行时返回 null。 */
function parseFrame(frame) {
  const dataLines = frame
    .split('\n')
    .filter((line) => line.startsWith('data:'))
    .map((line) => line.slice(5).trimStart())
  if (!dataLines.length) return null
  const raw = dataLines.join('\n')
  if (!raw) return null
  try {
    const parsed = JSON.parse(raw)
    // 只接受对象载荷：数组/标量不是本协议的事件
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null
  } catch {
    // 非 JSON 的 data 行（代理注入的心跳/注释）：跳过，不炸整条流
    return null
  }
}

/**
 * 发起流式对话请求并逐事件回调。
 *
 * @param {object} payload 与 copilotChat 完全相同的请求体
 * @param {(event: object) => void} onEvent 每个解析出的 SSE 事件回调一次
 * @returns {Promise<Response>} 原始响应（流被完整消费后返回；调用方主要用它判断成败）
 */
export async function streamCopilotChat(payload, onEvent) {
  const token =
    typeof window !== 'undefined' ? window.localStorage.getItem('token') || '' : ''
  const response = await fetch('/api/ai/copilot/chat/stream', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'text/event-stream',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: JSON.stringify(payload),
  })
  await parseSseStream(response, onEvent)
  return response
}
