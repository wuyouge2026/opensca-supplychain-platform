import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  buildCopilotChatPayload,
  copilotChat,
  deleteCopilotConversation,
  getCopilotConversation,
  getCopilotStatus,
  listCopilotActions,
  listCopilotConversations,
} from '../api/client'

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

/** 会话列表一次取多少条（与抽屉保持一致，避免两边口径漂移）。 */
const CONVERSATION_LIMIT = 30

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
  return { role: item.role, content: item.content == null ? '' : String(item.content) }
}

/**
 * @param {object} [options]
 * @param {string} [options.page] 页面标识（后端据此选提示词组）；默认 /copilot
 * @param {string} [options.resourceType] 上下文资源类型，助手页固定 none
 * @param {string} [options.resourceId] 上下文资源 id，助手页固定空
 * @returns {object} 状态 + 动作
 */
export function useCopilotChat({
  page = '/copilot',
  resourceType = 'none',
  resourceId = '',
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
  // 智能体选择：localStorage 优先，其次后端默认，最后清单第一位
  const [agentChoice, setAgentChoice] = useState(() => readStoredAgentId())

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

  const refreshConversations = useCallback(async () => {
    setConversationsLoading(true)
    try {
      const items = await listCopilotConversations(CONVERSATION_LIMIT)
      setConversations(Array.isArray(items) ? items : [])
    } catch {
      // 会话列表是辅助信息：拉不到就空着，不能把整页拖垮（与抽屉的静默策略一致）
      setConversations([])
    } finally {
      setConversationsLoading(false)
    }
  }, [])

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
  }, [agentId])

  const send = useCallback(async (text) => {
    const question = (text || '').trim()
    if (!question || sending) return null
    setError('')
    setSending(true)
    const nextMessages = [...messages, { role: 'user', content: question }]
    setMessages(nextMessages)
    try {
      const data = await copilotChat(buildCopilotChatPayload({
        page,
        resourceType,
        resourceId,
        conversationId,
        question,
        agentId,
      }))
      setMessages([...nextMessages, {
        role: 'assistant',
        content: String(data?.answer ?? ''),
        toolCalls: Array.isArray(data?.toolCalls) ? data.toolCalls : [],
        // 提案挂在它所属的这条回答上：卡片不能脱离上下文单独漂在列表顶部
        proposedAction: data?.proposedAction || null,
      }])
      if (data?.conversationId) setConversationId(data.conversationId)
      // 新开的会话（首条消息）会出现在左侧会话列表里：回答落地后刷新一次；
      // 续聊不需要刷新（列表项的时间/条数不参与当前对话的展示）。
      if (conversationId == null) refreshConversations()
      return data
    } catch (err) {
      // 503/502/400 都在这里收口成可读文案；消息列表只保留用户那句（服务端没存成功）
      setError(err?.message || 'AI 助手暂时不可用')
      setMessages(nextMessages)
      return null
    } finally {
      setSending(false)
    }
  }, [agentId, conversationId, messages, page, refreshConversations, resourceId, resourceType, sending])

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
