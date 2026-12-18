import React, { useCallback, useMemo, useRef, useState } from 'react'
import Alert from '@mui/material/Alert'
import Avatar from '@mui/material/Avatar'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import CircularProgress from '@mui/material/CircularProgress'
import Divider from '@mui/material/Divider'
import Drawer from '@mui/material/Drawer'
import IconButton from '@mui/material/IconButton'
import List from '@mui/material/List'
import ListItem from '@mui/material/ListItem'
import ListItemButton from '@mui/material/ListItemButton'
import ListSubheader from '@mui/material/ListSubheader'
import Paper from '@mui/material/Paper'
import TextField from '@mui/material/TextField'
import Tooltip from '@mui/material/Tooltip'
import Typography from '@mui/material/Typography'
import { useTheme } from '@mui/material/styles'
import useMediaQuery from '@mui/material/useMediaQuery'
import AddCommentOutlinedIcon from '@mui/icons-material/AddCommentOutlined'
import AttachFileIcon from '@mui/icons-material/AttachFile'
import DeleteOutlineIcon from '@mui/icons-material/DeleteOutline'
import LightbulbOutlinedIcon from '@mui/icons-material/LightbulbOutlined'
import MenuIcon from '@mui/icons-material/Menu'
import PersonOutlineIcon from '@mui/icons-material/PersonOutline'
import SendIcon from '@mui/icons-material/Send'
import SmartToyIcon from '@mui/icons-material/SmartToy'
import { CHAT_ATTACHMENT_ACCEPT } from '../api/client'
import { CopilotActionCard, formatConversationTime } from '../components/CopilotDrawer'
import CopilotToolbar from '../components/CopilotToolbar'
import CopilotTimeline from '../components/CopilotTimeline'
import { useCopilotChat } from '../hooks/useCopilotChat'
import { groupConversationsByProject } from '../utils/copilotHistory'
import { COPILOT_PAGE_DRAFT_KEY } from '../utils/copilotDraft'

/**
 * AI 助手独立页（2026-12-14）。
 *
 * 布局对齐参考产品（CyberStrikeAI 的 chat 页）：左侧固定 272px 会话栏（列表 / 新建 /
 * 删除，当前项高亮）+ 右侧主区（头部 / 消息流 / 待确认提案 / 输入区），整页定高、
 * 两栏各自滚动。窄屏（< md）会话栏收进临时 Drawer，由头部按钮打开。
 *
 * 与右侧抽屉（components/CopilotDrawer.jsx）的关系：
 * - **并存**：抽屉保持原有浮层形态不动（右下角悬浮按钮仍然可用），本页是新的全屏表面；
 * - **不共享会话**：两个表面的对话互不串联——抽屉是「边看页面边问」的快捷通道，
 *   本页是「专心聊」的工作台；各自持有自己的 conversationId，互不覆盖对方的消息。
 *   它们共用同一个后端会话存储，因此在抽屉里聊过的记录会出现在本页的会话列表里
 *   （点开即续聊），这正是我们想要的衔接方式：共享历史，不共享进行中的上下文。
 *
 * 视觉沿用本应用的既有语言：textTransform:'none'、圆角 6/12、muted 边框、15.5/1.8 正文。
 * 不用参考产品的执行模式选择器（single/deep/plan_execute/supervisor）：本后端没有这个
 * 概念，放上去就是一个不产生任何效果的死控件。智能体选择器才是这里真实存在的维度。
 */

/** 会话项：标题 + 相对时间 + 消息数，当前会话高亮（aria-current + selected）。 */
function ConversationListItem({
  item,
  currentId,
  onSelect,
  onDelete,
}) {
  const isCurrent = currentId != null && item.id === currentId
  return (
    <ListItem
      disableGutters
      sx={{ mb: 0.5 }}
      secondaryAction={(
        <Tooltip title="删除该对话">
          <IconButton
            edge="end"
            size="small"
            aria-label={`copilot-conversation-delete-${item.id}`}
            onClick={() => onDelete(item.id)}
            sx={{ width: 30, height: 30 }}
          >
            <DeleteOutlineIcon sx={{ fontSize: 17 }} />
          </IconButton>
        </Tooltip>
      )}
    >
      <ListItemButton
        aria-label={`copilot-conversation-${item.id}`}
        aria-current={isCurrent ? 'page' : undefined}
        selected={isCurrent}
        onClick={() => onSelect(item.id)}
        sx={{
          borderRadius: 1.5,
          py: 0.75,
          pr: 4.5,
          '&.Mui-selected': { bgcolor: 'action.selected' },
        }}
      >
        <Box sx={{ minWidth: 0 }}>
          <Typography noWrap sx={{ fontSize: 13.5, fontWeight: 500, lineHeight: 1.45 }}>
            {item.title || '新对话'}
          </Typography>
          <Typography noWrap sx={{ fontSize: 11.5, color: 'text.secondary' }}>
            {[formatConversationTime(item.updatedAt), `${item.messageCount || 0} 条消息`]
              .filter(Boolean)
              .join(' · ')}
          </Typography>
        </Box>
      </ListItemButton>
    </ListItem>
  )
}

/**
 * 会话栏：历史会话按项目分组展示（2026-12-18「会话展示与工作区项目关联」）。
 *
 * 分组在客户端完成（groupConversationsByProject）：项目组标题「项目：<名字>」，
 * 「未绑定」组兜底 resource_type='none' 等非 project 会话；工作区过滤与分组
 * 天然组合——过滤后的列表只会产出该项目的组（或仅剩未绑定组）。
 */
function ConversationList({
  conversations,
  loading,
  currentId,
  workspaces,
  onSelect,
  onDelete,
  onNew,
}) {
  const groups = useMemo(
    () => groupConversationsByProject(conversations, workspaces),
    [conversations, workspaces],
  )
  return (
    <Box
      component="aside"
      aria-label="copilot-conversations"
      data-testid="copilot-conversations"
      sx={{
        width: 272,
        flexShrink: 0,
        borderRight: '1px solid',
        borderColor: 'divider',
        display: 'flex',
        flexDirection: 'column',
        minHeight: 0,
      }}
    >
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, pl: 2, pr: 1, py: 1.25 }}>
        <Typography sx={{ flex: 1, fontSize: 12.5, fontWeight: 600, color: 'text.secondary', letterSpacing: '0.4px' }}>
          会话
        </Typography>
        <Tooltip title="新建对话">
          <span>
            <IconButton
              size="small"
              aria-label="copilot-conversation-new"
              onClick={onNew}
              sx={{ width: 32, height: 32 }}
            >
              <AddCommentOutlinedIcon fontSize="small" />
            </IconButton>
          </span>
        </Tooltip>
      </Box>
      <Divider />

      {loading ? (
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25, px: 2, py: 2 }}>
          <CircularProgress size={16} />
          <Typography sx={{ fontSize: 13, color: 'text.secondary' }}>正在加载…</Typography>
        </Box>
      ) : conversations.length === 0 ? (
        <Typography sx={{ px: 2, py: 1.75, fontSize: 13, color: 'text.secondary', lineHeight: 1.8 }}>
          还没有历史对话。提问后会保存在这里（仅你本人可见）。
        </Typography>
      ) : (
        <List dense sx={{ flex: 1, minHeight: 0, overflowY: 'auto', px: 1, py: 1 }}>
          {groups.map((group) => (
            <React.Fragment key={group.key}>
              <ListSubheader
                disableSticky
                data-testid={`copilot-history-section-${group.key}`}
                sx={{ fontSize: 11.5, fontWeight: 600, color: 'text.secondary', lineHeight: '26px', minHeight: 26, bgcolor: 'transparent', px: 1 }}
              >
                {group.label}
              </ListSubheader>
              {group.conversations.map((item) => (
                <ConversationListItem
                  key={item.id}
                  item={item}
                  currentId={currentId}
                  onSelect={onSelect}
                  onDelete={onDelete}
                />
              ))}
            </React.Fragment>
          ))}
        </List>
      )}

      <Divider />
      <Typography sx={{ px: 2, py: 1, fontSize: 11.5, color: 'text.secondary' }}>
        对话仅你本人可见
      </Typography>
    </Box>
  )
}

export default function CopilotPage() {
  const theme = useTheme()
  const narrow = useMediaQuery(theme.breakpoints.down('md'))
  const [sidebarOpen, setSidebarOpen] = useState(false)
  // 待发送附件（单文件）：chip 展示，随下一条消息一起走 multipart /chat/upload
  const [attachment, setAttachment] = useState(null)
  const fileInputRef = useRef(null)

  const chat = useCopilotChat({ draftStorageKey: COPILOT_PAGE_DRAFT_KEY })
  const {
    status,
    unavailable,
    actionsEnabled,
    agents,
    agentId,
    selectAgent,
    // V36 工具栏：编排模式/工作区/人机协同/模型通道
    toolbar,
    deepAgents,
    channels,
    workspaces,
    selectMode,
    selectWorkspace,
    setHitl,
    selectChannel,
    messages,
    messagesLoading,
    conversations,
    conversationsLoading,
    conversationId,
    outstandingProposals,
    sending,
    error,
    setError,
    send,
    reset,
    openConversation,
    removeConversation,
    recordActionOutcome,
    recordProposalOutcome,
    // 草稿持久化：input/setInput/clearInput 与 sessionStorage 同步（copilot.draft.page）
    input,
    setInput,
    clearInput,
    inputDraftBackup,
  } = chat

  const handleSend = useCallback(() => {
    const question = input.trim()
    if (!question && !attachment) return
    // 乐观清空（输入+存储键一并清）；请求失败时 send 内部按 inputDraftBackup 恢复草稿
    clearInput()
    setAttachment(null)
    send(question, attachment, { draftBackup: inputDraftBackup })
  }, [attachment, clearInput, input, inputDraftBackup, send])

  /** 附件选择：客户端预检 200MB（与服务端同值），超限给可读错误。 */
  const handleAttachmentChange = useCallback((event) => {
    const file = event.target.files && event.target.files[0]
    event.target.value = ''
    if (!file) return
    if (file.size > 200 * 1024 * 1024) {
      setError(`附件超过大小上限 200MB（当前 ${(file.size / (1024 * 1024)).toFixed(1)} MB）；大文件请到扫描中心使用直传通道上传`)
      return
    }
    setError('')
    setAttachment(file)
  }, [setError])

  const startNewConversation = useCallback(() => {
    // 新建对话 = 放弃当前草稿（属于被重置的上下文）：输入框与存储键一并清空
    clearInput()
    setAttachment(null)
    reset()
    setSidebarOpen(false)
  }, [clearInput, reset])

  // 当前绑定的工作区项目名（空串 = 未绑定；提示行据此显隐）
  const workspaceName = useMemo(() => {
    if (!toolbar.workspace) return ''
    const found = (Array.isArray(workspaces) ? workspaces : [])
      .find((project) => String(project?.id) === toolbar.workspace)
    return found?.name ? String(found.name) : `#${toolbar.workspace}`
  }, [toolbar.workspace, workspaces])

  const handleSelectConversation = useCallback((id) => {
    setSidebarOpen(false)
    openConversation(id)
  }, [openConversation])

  const conversationList = (
    <ConversationList
      conversations={conversations}
      loading={conversationsLoading}
      currentId={conversationId}
      workspaces={workspaces}
      onSelect={handleSelectConversation}
      onDelete={removeConversation}
      onNew={startNewConversation}
    />
  )

  return (
    <Box
      data-testid="copilot-page"
      sx={{
        display: 'flex',
        // Layout 的 main 是"可滚动 flex 列"，百分比高度在 flex 项里不稳定；
        // 直接按视口扣掉顶栏与内边距算整页高度，两栏各自滚动更可控。
        height: { xs: 'calc(100dvh - 128px)', md: 'calc(100dvh - 96px)' },
        minHeight: 420,
        border: '1px solid',
        borderColor: 'divider',
        borderRadius: 2,
        bgcolor: 'background.paper',
        overflow: 'hidden',
      }}
    >
      {narrow ? null : conversationList}

      {narrow ? (
        <Drawer anchor="left" open={sidebarOpen} onClose={() => setSidebarOpen(false)}>
          <Box sx={{ width: 272, maxWidth: '86vw', height: '100%' }}>{conversationList}</Box>
        </Drawer>
      ) : null}

      <Box sx={{ flex: 1, minWidth: 0, minHeight: 0, display: 'flex', flexDirection: 'column' }}>
        {/* 头部：标题 + 模型 + 新建 + 智能体选择（窄屏换行，375px 也不挤） */}
        <Box
          sx={{
            display: 'flex',
            alignItems: 'center',
            flexWrap: 'wrap',
            gap: 1,
            px: { xs: 1.5, md: 2 },
            py: 1,
            borderBottom: '1px solid',
            borderColor: 'divider',
          }}
        >
          {narrow ? (
            <IconButton
              size="small"
              aria-label="copilot-sidebar-toggle"
              onClick={() => setSidebarOpen(true)}
              sx={{ width: 34, height: 34 }}
            >
              <MenuIcon fontSize="small" />
            </IconButton>
          ) : null}

          <Avatar
            variant="rounded"
            sx={{ width: 34, height: 34, borderRadius: 1.5, bgcolor: 'primary.main' }}
          >
            <SmartToyIcon sx={{ fontSize: 20 }} />
          </Avatar>

          <Box sx={{ flex: 1, minWidth: 0 }}>
            <Typography sx={{ fontSize: 16, fontWeight: 600, lineHeight: 1.3 }}>AI 助手</Typography>
            <Typography noWrap sx={{ fontSize: 11.5, color: 'text.secondary' }}>
              通用问答 · 只读平台数据
            </Typography>
          </Box>

          {status.model ? (
            <Chip
              size="small"
              label={status.model}
              sx={{ height: 22, fontSize: 11.5, bgcolor: 'action.hover', display: { xs: 'none', sm: 'inline-flex' } }}
            />
          ) : null}

          <Tooltip title="新建对话">
            <span>
              <IconButton
                size="small"
                aria-label="copilot-new-chat"
                onClick={startNewConversation}
                disabled={!messages.length && conversationId == null}
                sx={{ width: 34, height: 34 }}
              >
                <AddCommentOutlinedIcon fontSize="small" />
              </IconButton>
            </span>
          </Tooltip>
        </Box>

        {/* 消息流：独立滚动，长回答不把输入区顶出视野 */}
        <Box data-testid="copilot-messages" aria-label="copilot-messages" sx={{ flex: 1, minHeight: 0, overflowY: 'auto' }}>
          <Box sx={{ maxWidth: 880, mx: 'auto', px: { xs: 1.5, md: 2 }, py: 2 }}>
            {unavailable ? (
              <Alert severity="warning" sx={{ mb: 1.5, fontSize: 13, borderRadius: 1.5 }}>
                大模型未启用或未配置：请到「AI 大模型配置」启用 LLM 并填写 Endpoint 与 API Key 后再使用。
              </Alert>
            ) : null}

            {messagesLoading ? (
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25, py: 2 }}>
                <CircularProgress size={18} />
                <Typography sx={{ fontSize: 13.5, color: 'text.secondary' }}>正在加载对话…</Typography>
              </Box>
            ) : messages.length === 0 && !sending ? (
              <Box
                sx={{
                  display: 'flex',
                  flexDirection: 'column',
                  alignItems: 'center',
                  textAlign: 'center',
                  gap: 1.25,
                  px: 2,
                  py: { xs: 4, md: 8 },
                }}
              >
                <Box
                  sx={{
                    width: 52,
                    height: 52,
                    borderRadius: '50%',
                    bgcolor: 'action.hover',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                  }}
                >
                  <LightbulbOutlinedIcon sx={{ fontSize: 26, color: 'text.secondary' }} />
                </Box>
                <Typography sx={{ fontSize: 15, fontWeight: 600 }}>
                  {unavailable ? 'AI 助手暂不可用' : '可以帮你解答'}
                </Typography>
                <Typography sx={{ fontSize: 13, color: 'text.secondary', lineHeight: 1.8, maxWidth: 420 }}>
                  {unavailable
                    ? '大模型未配置时无法发起对话；配置完成后刷新即可使用。'
                    : '解释风险 / 扫描结果、给出修复方向，或引导你在平台内完成操作。回答依据平台只读数据。'}
                </Typography>
                {workspaceName ? (
                  <Typography
                    data-testid="copilot-workspace-binding-hint"
                    sx={{ fontSize: 12.5, color: 'primary.main', fontWeight: 500 }}
                  >
                    当前会话将关联到项目：{workspaceName}
                  </Typography>
                ) : null}
              </Box>
            ) : (
              <List disablePadding>
                {messages.map((item, index) => {
                  const isUser = item.role === 'user'
                  return (
                    <ListItem
                      key={index}
                      disableGutters
                      disablePadding
                      sx={{
                        mb: 2,
                        alignItems: 'flex-start',
                        flexDirection: isUser ? 'row-reverse' : 'row',
                        gap: 1.25,
                      }}
                    >
                      <Avatar
                        sx={{
                          width: 28,
                          height: 28,
                          flexShrink: 0,
                          fontSize: 13,
                          bgcolor: isUser ? 'primary.main' : 'action.hover',
                          color: isUser ? 'primary.contrastText' : 'text.secondary',
                        }}
                      >
                        {isUser
                          ? <PersonOutlineIcon sx={{ fontSize: 17 }} />
                          : <SmartToyIcon sx={{ fontSize: 17 }} />}
                      </Avatar>
                      <Box
                        sx={{
                          display: 'flex',
                          flexDirection: 'column',
                          alignItems: isUser ? 'flex-end' : 'flex-start',
                          gap: 1,
                          flex: 1,
                          minWidth: 0,
                        }}
                      >
                        <Paper
                          elevation={0}
                          sx={{
                            px: 2,
                            py: 1.25,
                            borderRadius: 2,
                            maxWidth: '100%',
                            minWidth: 0,
                            whiteSpace: 'pre-wrap',
                            wordBreak: 'break-word',
                            fontSize: 15,
                            lineHeight: 1.8,
                            bgcolor: isUser ? 'primary.main' : 'action.hover',
                            color: isUser ? 'primary.contrastText' : 'text.primary',
                          }}
                        >
                          {item.attachment ? (
                            <Typography
                              data-testid={`copilot-message-attachment-${index}`}
                              sx={{ fontSize: 12, fontWeight: 500, mb: 0.5, opacity: 0.9 }}
                            >
                              📎 {item.attachment.name}
                              {item.attachment.size
                                ? `（${(item.attachment.size / (1024 * 1024)).toFixed(1)} MB）`
                                : ''}
                            </Typography>
                          ) : null}
                          {item.content}
                          {item.streaming && Array.isArray(item.timeline) && item.timeline.length > 0 ? (
                            <CopilotTimeline timeline={item.timeline} streaming />
                          ) : null}
                          {!item.streaming && Array.isArray(item.timeline) && item.timeline.length > 0 ? (
                            <CopilotTimeline
                              timeline={item.timeline}
                              durationMs={item.durationMs}
                              messageKey={item.id ?? index}
                            />
                          ) : null}
                          {!item.streaming && Array.isArray(item.toolCalls) && item.toolCalls.length > 0 ? (
                            <Box sx={{ mt: 1, pt: 1, borderTop: '1px dashed', borderColor: 'divider' }}>
                              {item.toolCalls.map((call, callIndex) => (
                                <Typography
                                  key={`${call?.tool || 'tool'}-${callIndex}`}
                                  sx={{ fontSize: 11.5, color: call?.ok === false ? 'warning.main' : 'text.secondary' }}
                                >
                                  {call?.ok === false
                                    ? `${call?.tool || '工具'}：查询失败（${call?.error || '原因未知'}）`
                                    : `已查询 ${call?.tool || '工具'}${call?.rows == null ? '' : `（${call.rows} 条）`}`}
                                </Typography>
                              ))}
                            </Box>
                          ) : null}
                        </Paper>
                        {!isUser && item.proposedAction && actionsEnabled ? (
                          <Box sx={{ width: '100%' }}>
                            <CopilotActionCard
                              proposal={item.proposedAction}
                              onOutcome={(outcome) => recordActionOutcome(index, outcome)}
                            />
                          </Box>
                        ) : null}
                      </Box>
                    </ListItem>
                  )
                })}
                {sending && !messages.some((item) => item.streaming) ? (
                  <ListItem disableGutters disablePadding>
                    <CircularProgress size={18} sx={{ mr: 1.25 }} />
                    <Typography sx={{ fontSize: 13.5, color: 'text.secondary' }}>
                      正在基于当前数据思考…
                    </Typography>
                  </ListItem>
                ) : null}
              </List>
            )}
          </Box>
        </Box>

        {/* 待确认的动作提案：刷新/换会话后仍能看见之前发起、尚未执行的动作 */}
        {actionsEnabled && outstandingProposals.length > 0 ? (
          <Box
            data-testid="copilot-pending-actions"
            sx={{
              borderTop: '1px solid',
              borderColor: 'divider',
              bgcolor: 'action.hover',
              px: { xs: 1.5, md: 2 },
              py: 1.25,
              maxHeight: 240,
              overflowY: 'auto',
            }}
          >
            <Typography sx={{ fontSize: 12.5, fontWeight: 600, color: 'text.secondary' }}>
              待确认的动作提案
            </Typography>
            <Typography sx={{ fontSize: 11.5, color: 'text.secondary', lineHeight: 1.6, mb: 1 }}>
              这些是之前发起、还没有确认执行的动作；可以确认或取消。
            </Typography>
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1, maxWidth: 880, mx: 'auto' }}>
              {outstandingProposals.map((item) => (
                <CopilotActionCard
                  key={item.proposalId}
                  proposal={item}
                  onOutcome={(outcome) => recordProposalOutcome(item.proposalId, outcome)}
                />
              ))}
            </Box>
          </Box>
        ) : null}

        {error ? (
          <Alert
            severity="error"
            onClose={() => setError('')}
            sx={{ mx: { xs: 1.5, md: 2 }, mb: 0.5, fontSize: 13, borderRadius: 1.5 }}
          >
            {error}
          </Alert>
        ) : null}

        {/* V36 工具栏：编排模式 / 工作区 / 人机协同 / 角色 / 模型通道——紧贴输入区正上方，
            贴近对话动作发生的位置（用户反馈：原来挂在消息流上方离输入区太远）。
            角色选择器从原头部位置收进工具栏，与抽屉共用同一组件（语义不分叉）。 */}
        <Box sx={{ px: { xs: 1.5, md: 2 }, pt: 0.5 }}>
          <Box sx={{ maxWidth: 880, mx: 'auto' }}>
            <CopilotToolbar
              agents={agents}
              agentGroups={status.agentGroups}
              agentId={agentId}
              onAgentChange={selectAgent}
              mode={toolbar.mode}
              onModeChange={selectMode}
              deepAgents={deepAgents}
              workspaces={workspaces}
              workspaceValue={toolbar.workspace}
              onWorkspaceChange={selectWorkspace}
              hitl={toolbar.hitl}
              onHitlChange={setHitl}
              channels={channels}
              channelId={toolbar.channelId}
              onChannelChange={selectChannel}
              disabled={sending || unavailable}
            />
          </Box>
        </Box>

        {/* 输入区：整块聚焦高亮；窄屏下文本域与发送键仍在一行，不被挤出可视区 */}
        <Box sx={{ px: { xs: 1.5, md: 2 }, pt: 1, pb: 1.5 }}>
          <Box sx={{ maxWidth: 880, mx: 'auto' }}>
            {attachment ? (
              <Box sx={{ display: 'flex', justifyContent: 'flex-end', mb: 0.75 }}>
                <Chip
                  data-testid="copilot-attachment-chip"
                  icon={<AttachFileIcon sx={{ fontSize: 16 }} />}
                  label={`${attachment.name}${attachment.size ? `（${(attachment.size / (1024 * 1024)).toFixed(1)} MB）` : ''}`}
                  onDelete={() => setAttachment(null)}
                  sx={{ maxWidth: '100%', fontSize: 12.5, borderRadius: 1.5 }}
                />
              </Box>
            ) : null}
            <Paper
              elevation={0}
              variant="outlined"
              sx={{
                display: 'flex',
                alignItems: 'flex-end',
                gap: 1,
                p: 0.75,
                pl: 1.5,
                borderRadius: 2,
                transition: 'box-shadow 150ms, border-color 150ms',
                '&:focus-within': {
                  borderColor: 'primary.main',
                  boxShadow: '0 0 0 3px rgba(50,102,227,0.12)',
                },
              }}
            >
              <input
                ref={fileInputRef}
                type="file"
                accept={CHAT_ATTACHMENT_ACCEPT}
                data-testid="copilot-attachment-input"
                style={{ display: 'none' }}
                onChange={handleAttachmentChange}
              />
              <Tooltip title="添加附件（zip/jar/war/tar.gz/png/jpg，≤200MB）">
                <span>
                  <IconButton
                    aria-label="copilot-attach"
                    data-testid="copilot-attach-button"
                    disabled={sending || unavailable}
                    onClick={() => fileInputRef.current?.click()}
                    sx={{ width: 36, height: 36, flexShrink: 0, mb: 0.25 }}
                  >
                    <AttachFileIcon />
                  </IconButton>
                </span>
              </Tooltip>
              <TextField
                variant="standard"
                fullWidth
                multiline
                maxRows={5}
                placeholder={unavailable ? '未配置大模型，暂不可用' : '输入问题…'}
                value={input}
                disabled={sending || unavailable}
                onChange={(event) => setInput(event.target.value)}
                onKeyDown={(event) => {
                  if (event.key === 'Enter' && !event.shiftKey) {
                    event.preventDefault()
                    handleSend()
                  }
                }}
                sx={{
                  minWidth: 0,
                  '& .MuiInputBase-root': { fontSize: 15, lineHeight: 1.7, py: 0.75 },
                  '& .MuiInputBase-root:before, & .MuiInputBase-root:after': { display: 'none' },
                }}
              />
              <Button
                variant="contained"
                aria-label="copilot-send"
                disabled={sending || unavailable || (!input.trim() && !attachment)}
                onClick={handleSend}
                sx={{ minWidth: 44, width: 44, height: 44, borderRadius: 2, flexShrink: 0 }}
              >
                <SendIcon />
              </Button>
            </Paper>
            <Typography sx={{ fontSize: 11.5, color: 'text.secondary', mt: 0.75, textAlign: 'center' }}>
              Enter 发送 · Shift + Enter 换行 · 可附扫描制品（≤200MB） · AI 生成内容仅供参考
            </Typography>
          </Box>
        </Box>
      </Box>
    </Box>
  )
}
