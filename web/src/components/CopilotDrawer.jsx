import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import Alert from '@mui/material/Alert'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import CircularProgress from '@mui/material/CircularProgress'
import Divider from '@mui/material/Divider'
import Drawer from '@mui/material/Drawer'
import Fab from '@mui/material/Fab'
import IconButton from '@mui/material/IconButton'
import List from '@mui/material/List'
import ListItem from '@mui/material/ListItem'
import ListItemButton from '@mui/material/ListItemButton'
import Paper from '@mui/material/Paper'
import TextField from '@mui/material/TextField'
import Tooltip from '@mui/material/Tooltip'
import Typography from '@mui/material/Typography'
import AddCommentOutlinedIcon from '@mui/icons-material/AddCommentOutlined'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import CloseIcon from '@mui/icons-material/Close'
import DeleteOutlineIcon from '@mui/icons-material/DeleteOutline'
import HistoryIcon from '@mui/icons-material/History'
import SendIcon from '@mui/icons-material/Send'
import SmartToyIcon from '@mui/icons-material/SmartToy'
import {
  buildCopilotChatPayload,
  clearCopilotConversations,
  copilotChat,
  deleteCopilotConversation,
  getCopilotConversation,
  getCopilotStatus,
  listCopilotConversations,
} from '../api/client'

const DRAWER_WIDTH = 400
const CONVERSATION_LIMIT = 30

/** 按路径推断上下文类型与资源 id（服务端只按 id 取数，前端不传自由文本）。 */
export function resolveContext(pathname) {
  const path = pathname || '/'
  const match = (regex) => {
    const found = path.match(regex)
    return found ? found[1] : null
  }
  const findingId = match(/^\/(?:risks|findings)\/(\d+)/)
  if (findingId) return { resourceType: 'finding', resourceId: findingId }
  const projectId = match(/^\/projects\/(\d+)/)
  if (projectId) return { resourceType: 'project', resourceId: projectId }
  const scanId = match(/^\/scans\/(\d+)/)
  if (scanId) return { resourceType: 'scan', resourceId: scanId }
  return { resourceType: 'none', resourceId: '' }
}

/**
 * 历史列表的时间展示：近 7 天用相对时间，更早显示日期。
 *
 * @param value ISO 时间字符串
 * @param now 当前时间戳（注入以便测试确定性）
 */
export function formatConversationTime(value, now = Date.now()) {
  if (!value) return ''
  const time = new Date(value).getTime()
  if (Number.isNaN(time)) return ''
  const minutes = Math.floor((now - time) / 60000)
  if (minutes < 1) return '刚刚'
  if (minutes < 60) return `${minutes} 分钟前`
  const hours = Math.floor(minutes / 60)
  if (hours < 24) return `${hours} 小时前`
  const days = Math.floor(hours / 24)
  if (days < 7) return `${days} 天前`
  const date = new Date(time)
  const pad = (num) => String(num).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`
}

/**
 * AI Copilot（右侧浮层对话窗）。
 *
 * 设计要点：
 * - 只发送「页面 + 资源类型/id + 会话 id + 问题」；**上下文由服务端按 id 取数**（带租户过滤），
 *   前端不传业务数据，避免越权与把不可信文本喂给模型；
 * - **对话历史以服务端为真相源**：续聊只提交 conversationId，前端不上传对话内容
 *   （否则可伪造 assistant 消息污染模型上下文）；
 * - 界面上的对话仍只存在内存，**不写入 localStorage**；服务端留存由
 *   opensca.copilot.retention-days 控制，0 = 关闭历史（此时不渲染历史入口）；
 * - 历史仅本人可见；删除/清空走显式确认；
 * - 大模型未配置时**明确置灰**并引导去「AI 大模型配置」。
 */
export default function CopilotDrawer() {
  const [open, setOpen] = useState(false)
  const [status, setStatus] = useState({ available: false, checked: false })
  const [view, setView] = useState('chat')
  const [messages, setMessages] = useState([])
  const [conversationId, setConversationId] = useState(null)
  const [conversations, setConversations] = useState([])
  const [historyLoading, setHistoryLoading] = useState(false)
  const [input, setInput] = useState('')
  const [sending, setSending] = useState(false)
  const [error, setError] = useState('')
  const listRef = useRef(null)
  const pathname = typeof window === 'undefined' ? '/' : window.location.pathname
  const context = useMemo(() => resolveContext(pathname), [pathname])
  const historyEnabled = Boolean(status.historyEnabled)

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

  useEffect(() => {
    if (listRef.current) listRef.current.scrollTop = listRef.current.scrollHeight
  }, [messages, sending])

  const refreshConversations = useCallback(async () => {
    setHistoryLoading(true)
    try {
      const items = await listCopilotConversations(CONVERSATION_LIMIT)
      setConversations(items)
    } catch (err) {
      setError(err.message || '历史对话加载失败')
      setConversations([])
    } finally {
      setHistoryLoading(false)
    }
  }, [])

  const startNewConversation = useCallback(() => {
    setMessages([])
    setConversationId(null)
    setInput('')
    setError('')
    setView('chat')
  }, [])

  const openHistory = useCallback(() => {
    setError('')
    setView('history')
    refreshConversations()
  }, [refreshConversations])

  const openConversation = useCallback(async (id) => {
    setError('')
    setHistoryLoading(true)
    try {
      const detail = await getCopilotConversation(id)
      const loaded = (detail?.messages || [])
        .filter((item) => item && (item.role === 'user' || item.role === 'assistant'))
        .map((item) => ({ role: item.role, content: item.content == null ? '' : String(item.content) }))
      setMessages(loaded)
      setConversationId(detail?.id == null ? id : detail.id)
      setView('chat')
    } catch (err) {
      setError(err.message || '历史对话加载失败')
    } finally {
      setHistoryLoading(false)
    }
  }, [])

  const handleDeleteConversation = useCallback(async (id) => {
    if (!window.confirm('删除这条对话？删除后不可恢复。')) return
    try {
      await deleteCopilotConversation(id)
      if (conversationId === id) startNewConversation()
      await refreshConversations()
    } catch (err) {
      setError(err.message || '删除失败')
    }
  }, [conversationId, refreshConversations, startNewConversation])

  const handleClearAll = useCallback(async () => {
    if (!window.confirm('清空我的全部对话？此操作不可恢复。')) return
    try {
      await clearCopilotConversations()
      startNewConversation()
      await refreshConversations()
    } catch (err) {
      setError(err.message || '清空失败')
    }
  }, [refreshConversations, startNewConversation])

  const quickAsks = context.resourceType === 'finding'
    ? ['这个风险的影响是什么？', '应该怎么修复？', '是否需要立即处理？']
    : context.resourceType === 'scan'
      ? ['这次扫描的结果怎么看？', '有哪些高风险项？']
      : ['这个平台能做什么？', '怎么发起一次扫描？', '怎么处理复核与复测？']

  const handleSend = useCallback(async (text) => {
    const question = (text || '').trim()
    if (!question || sending) return
    setError('')
    setSending(true)
    const nextMessages = [...messages, { role: 'user', content: question }]
    setMessages(nextMessages)
    setInput('')
    try {
      const data = await copilotChat(buildCopilotChatPayload({
        page: pathname,
        resourceType: context.resourceType,
        resourceId: context.resourceId,
        conversationId,
        question,
      }))
      setMessages([...nextMessages, { role: 'assistant', content: String(data?.answer || '') }])
      if (data?.conversationId) setConversationId(data.conversationId)
    } catch (err) {
      setError(err.message || 'AI 助手暂时不可用')
      setMessages(nextMessages)
    } finally {
      setSending(false)
    }
  }, [context, conversationId, messages, pathname, sending])

  const unavailable = status.checked && !status.available

  const historyHint = historyEnabled
    ? ` 对话会保存到「历史对话」（仅你本人可见，${status.retentionDays || 30} 天后自动删除）。`
    : ''

  return (
    <>
      <Tooltip title={unavailable ? 'AI 助手未启用（需配置大模型）' : 'AI 助手'}>
        <Fab
          aria-label="copilot-open"
          color="primary"
          size="medium"
          onClick={() => setOpen(true)}
          sx={{ position: 'fixed', right: 24, bottom: 24, zIndex: (theme) => theme.zIndex.speedDial }}
        >
          <SmartToyIcon />
        </Fab>
      </Tooltip>

      <Drawer anchor="right" open={open} onClose={() => setOpen(false)}>
        <Box sx={{ width: DRAWER_WIDTH, height: '100%', display: 'flex', flexDirection: 'column' }} role="region" aria-label="copilot-panel">
          <Box sx={{ px: 2, py: 1.5, display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
              {view === 'history' ? (
                <IconButton size="small" aria-label="copilot-history-back" onClick={() => setView('chat')}>
                  <ArrowBackIcon fontSize="small" />
                </IconButton>
              ) : (
                <SmartToyIcon color="primary" />
              )}
              <Typography variant="subtitle1" sx={{ fontWeight: 600 }}>
                {view === 'history' ? '历史对话' : 'AI 助手'}
              </Typography>
              {view === 'chat' && status.model ? <Chip size="small" label={status.model} /> : null}
            </Box>
            <Box>
              {view === 'chat' && historyEnabled ? (
                <Tooltip title="历史对话">
                  <IconButton size="small" aria-label="copilot-history" onClick={openHistory}>
                    <HistoryIcon fontSize="small" />
                  </IconButton>
                </Tooltip>
              ) : null}
              {view === 'chat' ? (
                <Tooltip title="新建对话">
                  <span>
                    <IconButton
                      size="small"
                      aria-label="copilot-new"
                      disabled={!messages.length && !conversationId}
                      onClick={startNewConversation}
                    >
                      <AddCommentOutlinedIcon fontSize="small" />
                    </IconButton>
                  </span>
                </Tooltip>
              ) : null}
              <IconButton size="small" aria-label="copilot-close" onClick={() => setOpen(false)}>
                <CloseIcon fontSize="small" />
              </IconButton>
            </Box>
          </Box>
          <Divider />

          {view === 'history' ? (
            <>
              <List sx={{ flex: 1, overflowY: 'auto', px: 1.5, py: 1 }}>
                {historyLoading ? (
                  <ListItem disableGutters>
                    <CircularProgress size={16} sx={{ mr: 1 }} />
                    <Typography variant="caption" sx={{ color: 'text.secondary' }}>正在加载…</Typography>
                  </ListItem>
                ) : conversations.length === 0 ? (
                  <Typography variant="body2" sx={{ color: 'text.secondary', px: 0.5, py: 1 }}>
                    还没有历史对话。提问后会自动保存（仅你本人可见）。
                  </Typography>
                ) : conversations.map((item) => (
                  <ListItem
                    key={item.id}
                    disableGutters
                    secondaryAction={(
                      <Tooltip title="删除该对话">
                        <IconButton
                          edge="end"
                          size="small"
                          aria-label={`copilot-history-delete-${item.id}`}
                          onClick={() => handleDeleteConversation(item.id)}
                        >
                          <DeleteOutlineIcon fontSize="small" />
                        </IconButton>
                      </Tooltip>
                    )}
                  >
                    <ListItemButton
                      aria-label={`copilot-conversation-${item.id}`}
                      onClick={() => openConversation(item.id)}
                      sx={{ borderRadius: 1 }}
                    >
                      <Box sx={{ minWidth: 0 }}>
                        <Typography variant="body2" noWrap sx={{ fontWeight: 500 }}>
                          {item.title || '新对话'}
                        </Typography>
                        <Typography variant="caption" sx={{ color: 'text.secondary' }}>
                          {formatConversationTime(item.updatedAt)} · {item.messageCount || 0} 条消息
                        </Typography>
                      </Box>
                    </ListItemButton>
                  </ListItem>
                ))}
              </List>
              <Divider />
              <Box sx={{ p: 1.5 }}>
                <Button
                  fullWidth
                  size="small"
                  color="error"
                  aria-label="copilot-clear-all"
                  disabled={!conversations.length}
                  onClick={handleClearAll}
                >
                  清空我的全部对话
                </Button>
              </Box>
            </>
          ) : (
            <>
              <Alert severity="info" sx={{ m: 1.5, mb: 0, py: 0.5, fontSize: 12 }}>
                AI 生成内容仅供参考，请以平台数据与人工判断为准。回答依据当前页面对应资源的只读数据。{historyHint}
              </Alert>

              {unavailable ? (
                <Alert severity="warning" sx={{ m: 1.5 }}>
                  大模型未启用或未配置：请到「AI 大模型配置」启用 LLM 并填写 Endpoint 与 API Key 后再使用。
                </Alert>
              ) : null}

              <List ref={listRef} sx={{ flex: 1, overflowY: 'auto', px: 1.5, py: 1 }}>
                {messages.length === 0 ? (
                  <Typography variant="body2" sx={{ color: 'text.secondary', px: 0.5, py: 1 }}>
                    可以问我：解释当前风险/扫描结果、给出修复方向，或引导你在平台内完成操作。
                  </Typography>
                ) : messages.map((item, index) => (
                  <ListItem key={index} disableGutters sx={{ display: 'block', mb: 1 }}>
                    <Paper
                      elevation={0}
                      sx={{
                        p: 1.25,
                        borderRadius: 2,
                        whiteSpace: 'pre-wrap',
                        fontSize: 13.5,
                        lineHeight: 1.7,
                        bgcolor: item.role === 'user' ? 'primary.main' : 'action.hover',
                        color: item.role === 'user' ? 'primary.contrastText' : 'text.primary',
                        ml: item.role === 'user' ? 6 : 0,
                        mr: item.role === 'user' ? 0 : 6,
                      }}
                    >
                      {item.content}
                    </Paper>
                  </ListItem>
                ))}
                {sending ? (
                  <ListItem disableGutters>
                    <CircularProgress size={16} sx={{ mr: 1 }} />
                    <Typography variant="caption" sx={{ color: 'text.secondary' }}>正在基于当前数据思考…</Typography>
                  </ListItem>
                ) : null}
              </List>

              {error ? <Alert severity="error" sx={{ mx: 1.5, mb: 1 }} onClose={() => setError('')}>{error}</Alert> : null}

              <Box sx={{ px: 1.5, pb: 0.5, display: 'flex', flexWrap: 'wrap', gap: 0.5 }}>
                {quickAsks.map((ask) => (
                  <Chip key={ask} size="small" label={ask} disabled={sending || unavailable} onClick={() => handleSend(ask)} />
                ))}
              </Box>

              <Box sx={{ p: 1.5, display: 'flex', gap: 1, alignItems: 'flex-end' }}>
                <TextField
                  fullWidth
                  size="small"
                  multiline
                  maxRows={4}
                  placeholder={unavailable ? '未配置大模型，暂不可用' : '输入问题，Enter 发送 / Shift+Enter 换行'}
                  value={input}
                  disabled={sending || unavailable}
                  onChange={(event) => setInput(event.target.value)}
                  onKeyDown={(event) => {
                    if (event.key === 'Enter' && !event.shiftKey) {
                      event.preventDefault()
                      handleSend(input)
                    }
                  }}
                />
                <Button
                  variant="contained"
                  aria-label="copilot-send"
                  disabled={sending || unavailable || !input.trim()}
                  onClick={() => handleSend(input)}
                  sx={{ minWidth: 44, height: 40 }}
                >
                  <SendIcon fontSize="small" />
                </Button>
              </Box>
            </>
          )}
        </Box>
      </Drawer>
    </>
  )
}
