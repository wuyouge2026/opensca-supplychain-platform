import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  buildCopilotChatPayload,
  copilotChat,
  deleteCopilotConversation,
  fetchProjects,
  getCopilotConversation,
  getCopilotStatus,
  listCopilotActions,
  listCopilotConversations,
  requireAttachmentSizeWithinLimit,
  streamCopilotChat,
  streamCopilotChatUpload,
} from '../api/client'
import { clearCopilotDraft, readCopilotDraft, writeCopilotDraft } from '../utils/copilotDraft'

/**
 * AI 助手对话状态机（**无 JSX**，供 pages/CopilotPage 使用）。
 *
 * 职责边界：
 * - 服务端交互全部走 api/client 里**已存在**的函数，不新造协议；
 * - 对话历史以服务端为真相源：续聊只提交 conversationId，不上传对话内容
 *   （否则客户端可伪造 assistant 消息污染模型上下文）；
 * - 确认/取消动作**不在本 hook 里实现**：那是 CopilotActionCard 的职责（409/403 的
 *   终态与锁定逻辑都在卡片内），这里只负责把卡片回报的终态写回消息 / 提案列表。
 *
 * 与抽屉（components/CopilotDrawer.jsx）的关系：
 * 抽屉目前自带一份等价逻辑，**本次刻意不改它**（它的用例锁定了现有行为，改造风险
 * 高于收益）。本 hook 把同一套状态机抽出来之后，抽屉是后续迁移的候选者：迁移时
 * 让抽屉改用本 hook、删掉内部重复的 state 与 effect 即可，页面无需改动。
 */

/** 智能体选择落在 localStorage 的键（只存 id，不存业务数据）。 */
export const AGENT_STORAGE_KEY = 'copilot.agentId'

/** 工具栏偏好（编排模式/工作区/通道/HITL）落在 localStorage 的键前缀。 */
export const TOOLBAR_STORAGE_KEY = 'copilot.toolbar'

/** 会话列表一次取多少条（与抽屉保持一致，避免两边口径漂移）。 */
const CONVERSATION_LIMIT = 30

/** 工具栏偏好的缺省值（hitl 默认 true=确认闸门）。 */
const DEFAULT_TOOLBAR = { mode: 'single', workspace: '', hitl: true, channelId: '' }

function readStoredToolbar() {
  if (typeof window === 'undefined') return { ...DEFAULT_TOOLBAR }
  try {
    const raw = window.localStorage.getItem(TOOLBAR_STORAGE_KEY)
    if (!raw) return { ...DEFAULT_TOOLBAR }
    const parsed = JSON.parse(raw)
    return {
      mode: parsed.mode === 'deep' ? 'deep' : 'single',
      workspace: typeof parsed.workspace === 'string' ? parsed.workspace : '',
      hitl: parsed.hitl === undefined ? true : Boolean(parsed.hitl),
      channelId: typeof parsed.channelId === 'string' ? parsed.channelId : '',
    }
  } catch {
    return { ...DEFAULT_TOOLBAR }
  }
}

function writeStoredToolbar(toolbar) {
  if (typeof window === 'undefined') return
  try {
    window.localStorage.setItem(TOOLBAR_STORAGE_KEY, JSON.stringify(toolbar))
  } catch {
    // 写失败只影响"下次记住"，不影响本次对话
  }
}

function readStoredAgentId() {
  if (typeof window === 'undefined') return null
  try {
    return window.localStorage.getItem(AGENT_STORAGE_KEY) || null
  } catch {
    // 隐私模式 / 存储被禁用：读不到就按默认智能体走，不影响对话
    return null
  }
}

function writeStoredAgentId(id) {
  if (typeof window === 'undefined' || !id) return
  try {
    window.localStorage.setItem(AGENT_STORAGE_KEY, id)
  } catch {
    // 写失败只影响"下次记住"，不影响本次对话
  }
}

/** 服务端历史消息只保留 role/content，其余字段（提案等）不入历史。 */
function toChatMessage(item) {
  const message = { role: item.role, content: item.content == null ? '' : String(item.content) }
  // 消息 id：服务端主键，折叠条 testid / 终态写回的稳定锚点；本地消息没有 id 时用下标。
  if (item.id != null) message.id = item.id
  // 持久化过程时间线（V35 process_json）：随会话详情一起下发，回放「AI 做了什么」。
  // 旧消息没有 process：时间线兜底为空数组，渲染层据此不显示折叠条。
  message.timeline = Array.isArray(item.process)
    ? item.process.filter(Boolean)
    : []
  if (item.durationMs != null) message.durationMs = item.durationMs
  return message
}

/**
 * 流式事件 → 消息 timeline 条目（只保留渲染需要的字段）。
 *
 * 过程时间线是给「回看 AI 做了什么」用的：不收原始 args（可能是大对象），
 * 收掩码后参数的可读摘要；tool_result 保留条数/耗时/失败原因。
 * 导出共享：抽屉（CopilotDrawer）的流式通路复用同一构造，避免两边口径漂移。
 */
export function timelineEntryOf(event) {
  const entry = { t: new Date().toISOString(), kind: event.kind }
  if (event.kind === 'phase') entry.phase = event.phase || 'thinking'
  if (event.kind === 'tool_call') {
    entry.tool = event.tool || ''
    entry.summary = argsSummary(event.args)
  }
  if (event.kind === 'tool_result') {
    entry.tool = event.tool || ''
    entry.ok = event.ok !== false
    if (event.rows != null) entry.rows = event.rows
    if (event.total != null && event.rows == null) entry.rows = event.total
    if (event.durationMs != null) entry.durationMs = event.durationMs
    if (event.error) entry.error = event.error
  }
  if (event.kind === 'answer_delta') {
    entry.text = event.text || ''
    entry.final = Boolean(event.final)
  }
  return entry
}

/** 掩码后参数的一行摘要（projectId=3, keyword=log4j）；凭据类键已由服务端掩码。 */
function argsSummary(args) {
  if (!args || typeof args !== 'object') return ''
  return Object.entries(args)
    .map(([key, value]) => `${key}=${typeof value === 'object' ? JSON.stringify(value) : String(value)}`)
    .join(', ')
}

/** 流式结束后的最终 timeline：服务端 done 带了封顶后的 process 数组就按它收口。 */
function finalTimeline(events, doneEvent) {
  if (Array.isArray(doneEvent?.process) && doneEvent.process.length) {
    return doneEvent.process.filter(Boolean)
  }
  return events
}

/**
 * @param {object} [options]
 * @param {string} [options.page] 页面标识（后端据此选提示词组）；默认 /copilot
 * @param {string} [options.resourceType] 上下文资源类型，助手页固定 none
 * @param {string} [options.resourceId] 上下文资源 id，助手页固定空
 * @param {string} [options.draftStorageKey] 输入框草稿的 sessionStorage 键（按表面区分，
 *   独立页/抽屉各一个键，互不覆盖）；不传则草稿不持久化（'' 值让读写工具直接短路）
 * @returns {object} 状态 + 动作
 */
export function useCopilotChat({
  page = '/copilot',
  resourceType = 'none',
  resourceId = '',
  draftStorageKey = '',
} = {}) {
  const [status, setStatus] = useState({ available: false, checked: false })
  const [messages, setMessages] = useState([])
  const [conversationId, setConversationId] = useState(null)
  const [conversations, setConversations] = useState([])
  const [conversationsLoading, setConversationsLoading] = useState(false)
  // 刷新后从服务端取回的待确认提案：对话历史只留 {role, content}，内联卡片随之丢失。
  const [pendingProposals, setPendingProposals] = useState([])
  const [messagesLoading, setMessagesLoading] = useState(false)
  const [sending, setSending] = useState(false)
  const [error, setError] = useState('')
  // 输入框草稿：sessionStorage 持久化（键由调用方按表面传入），路由切换/刷新后找回
  // 未发送的文字。初始值直接从存储回填；写入在 updateInput 里逐键同步（sessionStorage
  // 写入廉价，崩溃/刷新也不丢字，防抖反而引入"最后几个字符未落盘"的窗口）。
  const [input, setInputState] = useState(() => readCopilotDraft(draftStorageKey))
  const updateInput = useCallback((value) => {
    setInputState(value)
    writeCopilotDraft(draftStorageKey, value)
  }, [draftStorageKey])
  const clearInput = useCallback(() => {
    setInputState('')
    clearCopilotDraft(draftStorageKey)
  }, [draftStorageKey])
  // 流式回调在 streamCopilotChat 的闭包里同步推进消息；流中断后抢救「已到达的
  // timeline」不能等 React 渲染（ref 依赖 effect 提交），所以在事件回调里同步累积。
  const liveTimelineRef = useRef([])
  // 智能体选择：localStorage 优先，其次后端默认，最后清单第一位
  const [agentChoice, setAgentChoice] = useState(() => readStoredAgentId())
  // V36 工具栏偏好：编排模式/工作区/人机协同/模型通道（localStorage 记忆，跨会话保留）
  const [toolbar, setToolbar] = useState(() => readStoredToolbar())
  // 工作区可选清单：用户最近的项目（fetchProjects；失败静默为空清单）
  const [workspaces, setWorkspaces] = useState([])
  // 历史列表的工作区过滤（工作区选择器映射为会话资源绑定过滤）
  const [workspaceFilter, setWorkspaceFilter] = useState('')

  const updateToolbar = useCallback((patch) => {
    setToolbar((current) => {
      const next = { ...current, ...patch }
      writeStoredToolbar(next)
      return next
    })
  }, [])

  // 用 useMemo 固定引用：空清单每次渲染新数组会让下面几个 useMemo 的依赖每帧变化
  const agents = useMemo(
    () => (Array.isArray(status.agents) ? status.agents : []),
    [status.agents],
  )

  // 默认智能体：后端显式声明的 defaultAgent 有效则用它，否则退到清单第一位。
  // （后端把默认角色排在最前，因此两者通常一致。）
  const defaultAgent = useMemo(() => {
    const named = status.defaultAgent
    if (named && agents.some((item) => item.id === named)) return named
    return agents[0]?.id ?? null
  }, [agents, status.defaultAgent])

  const agentId = agentChoice && agents.some((item) => item.id === agentChoice)
    ? agentChoice
    : defaultAgent

  /**
   * 下拉分组的渲染顺序：后端给了 agentGroups 就按声明顺序分组；
   * 只给了每项 group 时按 group 排序（同组相邻）；都没有则单组平铺。
   */
  const groupedAgents = useMemo(() => {
    const declared = status.agentGroups && typeof status.agentGroups === 'object'
      ? Object.entries(status.agentGroups)
      : []
    if (declared.length) {
      return declared
        .map(([groupId, label]) => ({
          groupId,
          label,
          items: agents.filter((item) => item.group === groupId),
        }))
        .filter((group) => group.items.length)
    }
    const byGroup = [...agents].sort((a, b) => String(a?.group || '').localeCompare(String(b?.group || '')))
    return [{ groupId: 'all', label: null, items: byGroup }]
  }, [agents, status.agentGroups])

  // ── /status：只查一次；失败按「不可用」处理，页面据此给出可读空态 ──
  useEffect(() => {
    let cancelled = false
    getCopilotStatus()
      .then((data) => {
        if (!cancelled) setStatus({ ...data, checked: true })
      })
      .catch(() => {
        if (!cancelled) setStatus({ available: false, checked: true })
      })
    return () => {
      cancelled = true
    }
  }, [])

  // 工作区可选清单（V36）：拉一次用户最近项目；失败静默（工作区是辅助信息，不拖垮对话）
  useEffect(() => {
    let cancelled = false
    fetchProjects()
      .then((projects) => {
        if (!cancelled) setWorkspaces(Array.isArray(projects) ? projects : [])
      })
      .catch(() => {
        if (!cancelled) setWorkspaces([])
      })
    return () => {
      cancelled = true
    }
  }, [])

  /**
   * deep 白名单（后端 /status 下发）：编排模式选择器据此对非白名单角色禁用。
   */
  const deepAgents = useMemo(
    () => (Array.isArray(status.deepAgents) ? status.deepAgents : []),
    [status.deepAgents],
  )

  /**
   * 模型通道清单（管理员在 AI 配置里维护）：只展示 enabled 的通道。
   */
  const channels = useMemo(
    () => (Array.isArray(status.model_channels)
      ? status.model_channels.filter((channel) => channel && channel.enabled)
      : []),
    [status.model_channels],
  )

  const refreshConversations = useCallback(async () => {
    setConversationsLoading(true)
    try {
      // 工作区过滤（V36）：workspaceFilter 非空时映射为 resourceType='project' 的绑定过滤
      const items = await listCopilotConversations(CONVERSATION_LIMIT, workspaceFilter
        ? { resourceType: 'project', resourceId: workspaceFilter }
        : {})
      setConversations(Array.isArray(items) ? items : [])
    } catch {
      // 会话列表是辅助信息：拉不到就空着，不能把整页拖垮（与抽屉的静默策略一致）
      setConversations([])
    } finally {
      setConversationsLoading(false)
    }
  }, [workspaceFilter])

  // 状态判定完成后拉一次列表：/status 还没回来就发请求，等于是为一个可能关闭的功能
  // 先打一轮注定 404 的调用。
  useEffect(() => {
    if (!status.checked) return
    refreshConversations()
  }, [status.checked, refreshConversations])

  /**
   * 待确认提案：只在写动作开启时取一次。
   *
   * 失败时静默：AI 被关闭/无权限/网络异常时对话本身仍要能用，提案列表只是补充信息。
   */
  useEffect(() => {
    if (!status.actionsEnabled) return undefined
    let cancelled = false
    Promise.resolve()
      .then(() => listCopilotActions())
      .then((items) => {
        if (!cancelled) setPendingProposals(Array.isArray(items) ? items : [])
      })
      .catch(() => {})
    return () => {
      cancelled = true
    }
  }, [status.actionsEnabled])

  // 内联在消息上的提案 id：恢复列表里若还有同一条，只渲染内联那张，避免重复。
  const inlineProposalIds = useMemo(() => {
    const ids = new Set()
    messages.forEach((item) => {
      const id = item?.proposedAction?.proposalId
      if (id) ids.add(id)
    })
    return ids
  }, [messages])

  const outstandingProposals = useMemo(() => {
    const seen = new Set()
    return pendingProposals.filter((item) => {
      const id = item?.proposalId
      if (!id || seen.has(id) || inlineProposalIds.has(id)) return false
      seen.add(id)
      return true
    })
  }, [pendingProposals, inlineProposalIds])

  const reset = useCallback(() => {
    setMessages([])
    setConversationId(null)
    setError('')
  }, [])

  /**
   * 切换智能体：不同角色的系统提示与工具集不同，混在同一条会话里会让历史
   * assistant 消息按错误口径续答；因此切换即开新对话（与抽屉一致）。
   */
  const selectAgent = useCallback((nextId) => {
    if (!nextId || nextId === agentId) return
    setAgentChoice(nextId)
    writeStoredAgentId(nextId)
    setMessages([])
    setConversationId(null)
    setError('')
    clearInput()
  }, [agentId, clearInput])

  /**
   * 发送（流式）：text + 可选附件。
   *
   * 无附件 → POST /chat/stream（JSON，与改造前完全一致）；带附件 → POST /chat/upload
   * （multipart：file + meta，SSE 事件流同构）。附件路径没有旧 POST /chat 兜底
   * （multipart 语义无法映射到 JSON 端点），失败时只报可读错误、消息回滚。
   *
   * @param {string} text 问题文本
   * @param {File|null} [file] 可选附件；超限时抛可读错误且不发送
   * @returns {Promise<object|null>} assistant 消息；失败返回 null
   */
  const send = useCallback(async (text, file = null, options = {}) => {
    const question = (text || '').trim()
    if ((!question && !file) || sending) return null
    setError('')
    // 发送前备份草稿：发送是乐观清空（先清输入+存储再发请求），失败时用它把文字
    // 原样放回输入框与 sessionStorage——错误重试不丢字。
    const draftBackup = String(options.draftBackup ?? '')
    const restoreDraft = () => {
      setInputState(draftBackup)
      writeCopilotDraft(draftStorageKey, draftBackup)
    }
    if (file) {
      try {
        requireAttachmentSizeWithinLimit(file)
      } catch (sizeError) {
        setError(sizeError?.message || '附件超过大小上限 200MB')
        return null
      }
    }
    setSending(true)
    // 附件消息的气泡正文：有文字用文字；纯附件时给一句可读占位（服务端历史只存文字）。
    const displayText = question || `📎 ${file?.name || '附件'}`
    const nextMessages = [...messages, {
      role: 'user',
      content: displayText,
      ...(file ? { attachment: { name: file.name, size: file.size } } : {}),
    }]
    setMessages(nextMessages)
    // 工作区绑定（V36.1）：选了工作区时，本条消息的资源绑定以工作区为准——
    // 覆盖页面级 none/''，否则会话永远以 resource_type='none' 落库，绑定只是装饰。
    // 服务端只在**新会话首问**时取这两个字段建会话；续聊按会话持久化值走，
    // 因此同一会话内绑定不会漂移（切换工作区本就开新对话，见 selectWorkspace）。
    const hasWorkspace = Boolean(toolbar.workspace)
    const payload = buildCopilotChatPayload({
      page,
      resourceType: hasWorkspace ? 'project' : resourceType,
      resourceId: hasWorkspace ? toolbar.workspace : resourceId,
      conversationId,
      question,
      agentId,
      // V36 工具栏：编排模式（服务端对续聊以会话持久化值为准）/人机协同/模型通道
      mode: toolbar.mode,
      hitl: toolbar.hitl,
      channelId: toolbar.channelId,
    })
    try {
      // 流式通路：phase/tool_call/tool_result 实时进 timeline；answer_delta 实时改气泡；
      // proposedAction 只在 done 事件落地。事件对象里 kind 恒在，分派只认它。
      const timeline = []
      liveTimelineRef.current = timeline
      let streamedAnswer = ''
      let doneEvent = null
      let finalResponse = null
      const streamCall = file
        ? streamCopilotChatUpload(file, payload, (event) => consume(event))
        : streamCopilotChat(payload, (event) => consume(event))
      function consume(event) {
        if (!event || !event.kind) return
        if (event.kind === 'done') {
          doneEvent = event
          return
        }
        timeline.push(timelineEntryOf(event))
        if (event.kind === 'answer_delta') {
          streamedAnswer += event.text || ''
        }
        setMessages([...nextMessages, {
          role: 'assistant',
          content: streamedAnswer,
          streaming: true,
          timeline: [...timeline],
          toolCalls: [],
          proposedAction: null,
        }])
      }
      await streamCall
      const done = doneEvent || {}
      // 零事件流（网关截断 / 非流式响应被误路由到这里）：等价于失败，
      // 纯文字路径交给降级（旧端点拿完整回答）；附件路径没有 JSON 兜底，直接报错。
      if (doneEvent == null && streamedAnswer === '' && finalResponse == null) {
        throw new Error('流式响应为空')
      }
      const answer = String(finalResponse?.answer ?? streamedAnswer ?? '')
      const streamedMessage = {
        role: 'assistant',
        content: answer,
        streaming: false,
        timeline: finalTimeline(timeline, done),
        toolCalls: Array.isArray(done.toolCalls) ? done.toolCalls : [],
        proposedAction: done.proposedAction || null,
      }
      if (done.attachment != null) streamedMessage.attachment = done.attachment
      if (done.durationMs != null) streamedMessage.durationMs = done.durationMs
      setMessages([...nextMessages, streamedMessage])
      if (done.conversationId != null) setConversationId(done.conversationId)
      if (conversationId == null && done.conversationId != null) refreshConversations()
      return { ...streamedMessage, streamed: true }
    } catch (streamError) {
      if (file) {
        // 附件消息不走旧 JSON 端点兜底：multipart 语义无法映射，失败即回滚气泡
        setError(streamError?.message || '附件发送失败，请稍后重试')
        setMessages(nextMessages)
        restoreDraft()
        return null
      }
      // 流式中断：保留已到达的部分（liveTimelineRef 在事件回调里同步累积，
      // 不依赖 React 提交），降级调用旧 POST /chat 兜底完整回答；
      // 两边都失败才报「暂时不可用」。
      try {
        const data = await copilotChat(payload)
        const arrivedTimeline = Array.isArray(liveTimelineRef.current)
          ? [...liveTimelineRef.current]
          : []
        setMessages([...nextMessages, {
          role: 'assistant',
          content: String(data?.answer ?? ''),
          streaming: false,
          timeline: arrivedTimeline,
          toolCalls: Array.isArray(data?.toolCalls) ? data.toolCalls : [],
          proposedAction: data?.proposedAction || null,
        }])
        if (data?.conversationId) setConversationId(data.conversationId)
        if (conversationId == null) refreshConversations()
        setError(`流式通道中断，已用普通方式完成本次回答（${streamError?.message || '未知原因'}）`)
        return { ...(data || {}), streamed: false }
      } catch (err) {
        setError(err?.message || streamError?.message || 'AI 助手暂时不可用')
        setMessages(nextMessages)
        restoreDraft()
        return null
      }
    } finally {
      setSending(false)
    }
  }, [agentId, conversationId, draftStorageKey, messages, page, refreshConversations, resourceId, resourceType,
    sending, toolbar])

  /**
   * 选择工作区（V36）：绑定后续新会话的资源（resourceType='project'）并刷新历史列表过滤；
   * 「不绑定」（''）恢复无绑定语义。
   */
  const selectWorkspace = useCallback((projectId) => {
    const value = projectId ? String(projectId) : ''
    updateToolbar({ workspace: value })
    setWorkspaceFilter(value)
    // 工作区绑定影响的是"之后的会话"；切换即开新对话（与切角色同一理由——上下文不漂移）。
    // 草稿属于被丢弃的上下文：输入框与 sessionStorage 键一并清空。
    setMessages([])
    setConversationId(null)
    setError('')
    clearInput()
  }, [clearInput, updateToolbar])

  /** 编排模式切换：deep 仅白名单角色可用（服务端兜底忽略），切换即开新对话。 */
  const selectMode = useCallback((mode) => {
    if (mode !== 'single' && mode !== 'deep') return
    if (mode === toolbar.mode) return
    updateToolbar({ mode })
    setMessages([])
    setConversationId(null)
    setError('')
    clearInput()
  }, [clearInput, toolbar.mode, updateToolbar])

  /** 人机协同开关（逐请求生效，不重置会话）。 */
  const setHitl = useCallback((hitl) => {
    updateToolbar({ hitl: Boolean(hitl) })
  }, [updateToolbar])

  /** 模型通道切换（逐请求生效，不重置会话）。 */
  const selectChannel = useCallback((channelId) => {
    updateToolbar({ channelId: channelId || '' })
  }, [updateToolbar])

  const openConversation = useCallback(async (id) => {
    if (id == null) return
    setError('')
    setMessagesLoading(true)
    try {
      const detail = await getCopilotConversation(id)
      const loaded = (detail?.messages || [])
        .filter((item) => item && (item.role === 'user' || item.role === 'assistant'))
        .map(toChatMessage)
      setMessages(loaded)
      setConversationId(detail?.id == null ? id : detail.id)
    } catch (err) {
      setError(err?.message || '历史对话加载失败')
    } finally {
      setMessagesLoading(false)
    }
  }, [])

  const removeConversation = useCallback(async (id) => {
    if (id == null) return false
    const confirmed = typeof window === 'undefined'
      || window.confirm('删除这条对话？删除后不可恢复。')
    if (!confirmed) return false
    try {
      await deleteCopilotConversation(id)
      // 删的正是当前会话：清空对话区，避免留下一个"服务端已经没有"的续聊上下文
      if (conversationId === id) reset()
      await refreshConversations()
      return true
    } catch (err) {
      setError(err?.message || '删除失败')
      return false
    }
  }, [conversationId, refreshConversations, reset])

  /** 内联卡片终态写回所属消息：卡片卸载重挂后仍显示真实结果，不会退回「将要执行」。 */
  const recordActionOutcome = useCallback((index, outcome) => {
    setMessages((current) => current.map((item, messageIndex) => (
      messageIndex === index && item.proposedAction
        ? { ...item, proposedAction: { ...item.proposedAction, outcome } }
        : item
    )))
  }, [])

  /** 待确认列表里的卡片终态写回列表项（保留结果行，清空交给下一次服务端列表）。 */
  const recordProposalOutcome = useCallback((proposalId, outcome) => {
    if (!proposalId || !outcome) return
    setPendingProposals((current) => current.map((item) => (
      item?.proposalId === proposalId ? { ...item, outcome } : item
    )))
  }, [])

  return {
    status,
    // status 未回来之前不预先禁用；明确不可用才降级（页面据此给空态 + 禁用输入）
    unavailable: status.checked && !status.available,
    /**
     * 写动作开关：status 还没回来时按「开启」处理——提案只会由服务端返回，
     * 前端不需要预先拦截；明确关闭时才统一不渲染卡片与列表。
     */
    actionsEnabled: !status.checked || Boolean(status.actionsEnabled),
    agents,
    groupedAgents,
    agentId,
    selectAgent,
    // V36 工具栏：状态 + 动作（组件/页面据此渲染 CopilotToolbar 并透传给 payload）
    toolbar,
    deepAgents,
    channels,
    workspaces,
    workspaceFilter,
    selectMode,
    selectWorkspace,
    setHitl,
    selectChannel,
    messages,
    messagesLoading,
    conversationId,
    conversations,
    conversationsLoading,
    pendingProposals,
    outstandingProposals,
    sending,
    error,
    setError,
    // 输入框草稿：updateInput 逐键同步 sessionStorage；clearInput 供"乐观清空"与
    // 上下文切换用（键清除）；inputDraftBackup 传给 send，失败时按它恢复草稿
    input,
    setInput: updateInput,
    clearInput,
    inputDraftBackup: input,
    send,
    reset,
    openConversation,
    removeConversation,
    refreshConversations,
    recordActionOutcome,
    recordProposalOutcome,
  }
}

export default useCopilotChat
