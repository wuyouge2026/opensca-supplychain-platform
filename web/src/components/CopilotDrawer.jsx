import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import Alert from '@mui/material/Alert'
import Avatar from '@mui/material/Avatar'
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
import ListSubheader from '@mui/material/ListSubheader'
import Paper from '@mui/material/Paper'
import TextField from '@mui/material/TextField'
import Tooltip from '@mui/material/Tooltip'
import Typography from '@mui/material/Typography'
import AddCommentOutlinedIcon from '@mui/icons-material/AddCommentOutlined'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import AttachFileIcon from '@mui/icons-material/AttachFile'
import CloseIcon from '@mui/icons-material/Close'
import DeleteOutlineIcon from '@mui/icons-material/DeleteOutline'
import HistoryIcon from '@mui/icons-material/History'
import LightbulbOutlinedIcon from '@mui/icons-material/LightbulbOutlined'
import PersonOutlineIcon from '@mui/icons-material/PersonOutline'
import SendIcon from '@mui/icons-material/Send'
import SmartToyIcon from '@mui/icons-material/SmartToy'
import {
  buildCopilotChatPayload,
  cancelCopilotAction,
  CHAT_ATTACHMENT_ACCEPT,
  clearCopilotConversations,
  confirmCopilotAction,
  copilotChat,
  deleteCopilotConversation,
  getCopilotConversation,
  getCopilotStatus,
  listCopilotActions,
  listCopilotConversations,
  streamCopilotChat,
  streamCopilotChatUpload,
} from '../api/client'
import { groupForPath, pickPrompts } from '../constants/copilotPrompts'
import { timelineEntryOf } from '../hooks/useCopilotChat'
import { groupConversationsByProject } from '../utils/copilotHistory'
import { COPILOT_DRAWER_DRAFT_KEY, clearCopilotDraft, readCopilotDraft, writeCopilotDraft } from '../utils/copilotDraft'
import CopilotTimeline from './CopilotTimeline'
import CopilotToolbar from './CopilotToolbar'

// 浮层宽度：固定 400px 在中文长回答下换行过密，改为随断点放大；窄屏占满全宽。
const DRAWER_WIDTH = { xs: '100%', sm: 560, md: 640 }
const CONVERSATION_LIMIT = 30

/**
 * 按路径推断上下文类型与资源 id（服务端只按 id 取数，前端不传自由文本）。
 */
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
  // page：功能页面提示词组 key（copilotPrompts.groupForPath），后端协议不变
  return { resourceType: 'none', resourceId: '', page: groupForPath(path) }
}

/** 把上下文类型翻成用户看得懂的副标题，让用户知道 AI 在看哪条数据。 */
function describeContext(context) {
  if (context.resourceType === 'finding') return `当前风险 #${context.resourceId}`
  if (context.resourceType === 'project') return `当前项目 #${context.resourceId}`
  if (context.resourceType === 'scan') return `当前扫描 #${context.resourceId}`
  return '通用问答'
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
 *
 * 视觉规格（2026-09 改版）：正文 15.5/1.8、副标题 13、标签 12.5、快捷问题 13；
 * 宽度 640（md）/ 560（sm）/ 全宽（xs）。统一走 theme 色板，深浅色主题都成立。
 */
/** 工具调用轨迹的展示文案：让用户看见“这次回答查了什么”。 */
function toolCallLabel(call) {
  if (!call) return ''
  const name = call.tool || '工具'
  if (call.ok === false) {
    return `${name}：查询失败（${call.error || '原因未知'}）`
  }
  return `已查询 ${name}${call.rows == null ? '' : `（${call.rows} 条）`}`
}

/** 提案是否已过期（无 expiresAt 或非法时间视为未过期，避免把正常提案误锁死）。 */
function isProposalExpired(expiresAt, now = Date.now()) {
  if (!expiresAt) return false
  const time = new Date(expiresAt).getTime()
  return !Number.isNaN(time) && time <= now
}

/**
 * 剩余有效期的静态估算：只给「N 分钟后失效」这种相对提示，不做秒级倒计时。
 *
 * 倒计时会让人盯着时间而不是核对影响面；而且真正失效以服务端 409 为准。
 */
export function formatExpiresIn(expiresAt, now = Date.now()) {
  if (!expiresAt) return ''
  const time = new Date(expiresAt).getTime()
  if (Number.isNaN(time)) return ''
  const remaining = time - now
  if (remaining <= 0) return '已过期'
  // 分钟位向上取整：8 分 30 秒说成"9 分钟"最多多报不到 1 分钟，不会让人错过时限。
  // 但按小时展示时必须拆出余数：61 分钟原来说成"2 小时后失效"是把时限说过头了，
  // 现在显示"1 小时 1 分钟"——多报几个小时才会真的让人以为还来得及。
  const minutes = Math.ceil(remaining / 60000)
  if (minutes < 1) return '不到 1 分钟后失效'
  if (minutes < 60) return `${minutes} 分钟后失效`
  const hours = Math.floor(minutes / 60)
  const rest = minutes % 60
  return rest > 0
    ? `${hours} 小时 ${rest} 分钟后失效`
    : `${hours} 小时后失效`
}

/** 卡片已进入终态：结果行替代了按钮，不再属于「待确认」。清空由下一次服务端列表完成。 */
function isSettledOutcome(outcome) {
  return outcome?.phase === 'done' || outcome?.phase === 'cancelled'
}

/** 卡片已不可再操作的状态：按钮一律禁用。 */
const CARD_LOCKED_PHASES = new Set(['done', 'cancelled', 'expired', 'conflict', 'forbidden'])

/** 复核状态码 → 卡片上的中文：用户必须看清这批风险会被改成什么。 */
const REVIEW_STATUS_LABELS = {
  CONFIRMED: '已确认',
  FALSE_POSITIVE: '误报',
  FIXED: '已修复',
  WONT_FIX: '不修复',
}

function reviewStatusLabel(status) {
  if (!status) return ''
  return REVIEW_STATUS_LABELS[String(status).toUpperCase()] || String(status)
}

/**
 * 只有批次①的 finding 动作能用「条 / 上限 5 / 标记为该状态」这套文案：
 * 其余动作（报告、扫描、建档、修复建议）的 targetCount 恒为 1，也没有「复核状态」。
 */
const FINDING_ACTION_IDS = new Set(['finding.review', 'finding.retest'])

/** 批次②③动作的预览字段 → 中文标签（后端 preview 冻结的是英文请求字段）。 */
const PREVIEW_FIELD_LABELS = {
  name: '名称',
  code: '编号',
  version: '版本',
  projectId: '项目',
  projectName: '项目',
  customerId: '客户ID',
  customerName: '客户',
  repoUrl: '仓库',
  repoBranch: '分支',
  formats: '格式',
  reportType: '报告类型',
  assessmentId: '评估作业',
  scanTaskId: '扫描任务',
  status: '状态',
  preview: '预览',
  description: '描述',
  severity: '严重级别',
  title: '标题',
  comment: '备注',
  findingId: '关联发现',
  // 2026-12-19 阶段编排三动作（stage.transition / evidence.add / exception.create）的冻结字段。
  // status 保持「状态」不复用「目标状态」：scan.cancel 的 preview 也下发 status（当前状态），
  // 一个键只能有一个标签，目标语义由 fromStatus（当前状态）对照得出。
  stageNo: '阶段',
  fromStatus: '当前状态',
  owner: '负责人',
  note: '备注',
  kind: '证据类型',
  linkUrl: '链接',
  objectKey: '附件对象键',
  riskLevel: '风险级别',
  reason: '原因',
  compensation: '补偿措施',
  approver: '审批人',
  validUntil: '有效期至',
  gate: '门禁',
  gateMessage: '门禁详情',
  // 2026-12-20 收尾批：exception.revoke（撤销例外审批）预览行的例外 id。
  exceptionId: '例外',
}

/**
 * 预览值 → 可读文本；空值返回空串（调用方据此跳过整个字段，而不是渲染「编号：」）。
 *
 * 数组（如 formats）用顿号连接；布尔说人话；对象不猜结构——宁可不显示，
 * 也不要把 [object Object] 摆给用户。
 */
function formatPreviewValue(value) {
  if (value == null) return ''
  if (typeof value === 'string') return value.trim()
  if (typeof value === 'boolean') return value ? '是' : '否'
  if (typeof value === 'number') return Number.isFinite(value) ? String(value) : ''
  if (Array.isArray(value)) return value.map(formatPreviewValue).filter(Boolean).join('、')
  return ''
}

/**
 * 预览行 → 一行可读文本，覆盖后端三种形状：
 * - finding 行（finding.review / finding.retest / remediation.generate）：保持原有「级别 组件 标题」；
 * - 字段行（report.generate / scan.* / *.create 的 {name, code} 等）：「名称：X  编号：Y」；
 * - 纯字符串行：原样展示。
 *
 * exception.create 行也带 findingId（关联的具体风险）但没有 severity/title：finding 分支
 * 必须以「有 severity/title」为准——否则该行会被早返回吞成空串，落到通用渲染出中文标签。
 */
function describePreviewRow(item) {
  if (typeof item === 'string') return item.trim()
  if (typeof item === 'number') return String(item)
  if (!item || typeof item !== 'object' || Array.isArray(item)) return ''
  if (item.findingId != null && (item.severity != null || item.title != null)) {
    return `${item.severity ?? ''} ${item.componentName ?? ''} ${item.title ?? ''}`.trim()
  }
  return Object.entries(item)
    .map(([key, value]) => {
      const shown = formatPreviewValue(value)
      if (!shown) return ''
      const label = PREVIEW_FIELD_LABELS[key] || key
      return `${label}：${key.endsWith('Id') ? `#${shown}` : shown}`
    })
    .filter(Boolean)
    .join('  ')
}

/**
 * 动作确认卡片：把 /chat 返回的 proposedAction 变成「看得到影响面、再点确认」的一步。
 *
 * 措辞必须是「将要执行」而不是「已执行」：卡片出现时数据还没有变化，让用户误以为
 * 已经生效是写操作里最危险的误导。真正的结果行只在 confirm 成功后显示。
 *
 * 终态（已执行 / 已取消 / 409 / 403）通过 `onOutcome` 写回消息对象，而不是只留在本组件：
 * 抽屉关闭会卸载卡片，只存在组件内的话重新打开会把「已执行」退回「将要执行」，
 * 用户还能再点一次确认。父级持久化后，重开抽屉（或后续追加消息）仍显示真实终态。
 *
 * 409（过期 / 已执行）与 403（无 finding:review）都由服务端判定，前端只负责把
 * 原文展示出来并锁定卡片——不猜测、不重试、不把失败说成成功。
 */
export function CopilotActionCard({ proposal, onOutcome }) {
  // 终态优先取父级（消息对象）持久化的 outcome；busyPhase 只是本次请求的临时状态。
  const [busyPhase, setBusyPhase] = useState(null)
  const [localOutcome, setLocalOutcome] = useState(proposal?.outcome || null)
  const [localError, setLocalError] = useState('')
  // 请求进行中的同步锁：setState 要等下一次渲染，双击的第二下可能在按钮禁用前就进来。
  const inFlightRef = useRef(false)

  // 没有 id 的提案无法确认/取消，宁可不渲染也不能给出一张点了必然 404 的卡片。
  if (!proposal || !proposal.proposalId) return null
  const { proposalId, actionId, actionName, targetCount, summary, preview, expiresAt, expired: backendExpired } = proposal

  const outcome = proposal.outcome || localOutcome
  const phase = busyPhase || outcome?.phase || 'idle'
  const busy = phase === 'confirming' || phase === 'cancelling'
  // 过期灰态（2026-12-20）：后端 pending 列表对灰态窗口内的过期条目显式下发 expired=true，
  // 后端字段优先于本地 isProposalExpired 判定——两端时钟漂移时以库为准。
  const expired = backendExpired === true || isProposalExpired(expiresAt)
  const executedCount = outcome?.executedCount ?? null
  const message = busy ? '' : (outcome?.message || localError ||
    (backendExpired === true ? '已过期（有效期 10 分钟），请重新发起提案' : ''))
  const locked = busy || expired || CARD_LOCKED_PHASES.has(phase)
  // 409 后提案已失效：剩余有效期不再有意义，直接标明「已失效」。
  const expiryHint = expired ? '已过期' : phase === 'conflict' ? '已失效' : formatExpiresIn(expiresAt)
  const statusLabel = reviewStatusLabel(proposal.status)
  // summary 是批次②③动作的唯一「到底要做什么」说明；没有时保持旧卡片布局（不渲染空行）。
  const summaryText = typeof summary === 'string' ? summary.trim() : ''
  // 旧载荷可能没有 actionId：此时只有「没有 summary」才按批次①的 finding 文案渲染；
  // 其余未知动作用中性文案，绝不冒称「上限 5」或「标记为该状态」。
  const isFindingAction = FINDING_ACTION_IDS.has(actionId) || (!actionId && !summaryText)
  // 预览行先转成文本再过滤：空对象/空值字段不留空白项目符号。
  const previewRows = (Array.isArray(preview) ? preview : [])
    .map((item) => ({ item, text: describePreviewRow(item) }))
    .filter((row) => row.text)

  /** 把终态同时留在本地（单独渲染卡片时可用）和消息对象上（关闭/重开后仍在）。 */
  const finish = (next) => {
    setBusyPhase(null)
    setLocalOutcome(next)
    if (onOutcome) onOutcome(next)
  }

  /** 错误归类：只有服务端明确给出的 409/403 才是「终态」，其余保留可重试。 */
  const applyError = (err) => {
    const status = err?.status
    const text = err?.message || '操作失败，请稍后重试'
    if (status === 409) finish({ phase: 'conflict', message: text })
    else if (status === 403) finish({ phase: 'forbidden', message: text })
    else {
      setBusyPhase(null)
      setLocalError(text)
    }
  }

  const handleConfirm = async () => {
    if (inFlightRef.current) return
    if (isProposalExpired(expiresAt)) {
      finish({ phase: 'expired' })
      return
    }
    if (CARD_LOCKED_PHASES.has(phase)) return
    inFlightRef.current = true
    setBusyPhase('confirming')
    setLocalError('')
    try {
      const data = await confirmCopilotAction(proposalId)
      finish({
        phase: 'done',
        executedCount: typeof data?.targetCount === 'number' ? data.targetCount : null,
      })
    } catch (err) {
      applyError(err)
    } finally {
      inFlightRef.current = false
    }
  }

  const handleCancel = async () => {
    if (inFlightRef.current) return
    if (isProposalExpired(expiresAt)) {
      finish({ phase: 'expired' })
      return
    }
    if (CARD_LOCKED_PHASES.has(phase)) return
    inFlightRef.current = true
    setBusyPhase('cancelling')
    setLocalError('')
    try {
      await cancelCopilotAction(proposalId)
      finish({ phase: 'cancelled' })
    } catch (err) {
      applyError(err)
    } finally {
      inFlightRef.current = false
    }
  }

  // 成功：卡片换成结果行，留在消息里让用户看得见结果（而不是弹一个转身即逝的 toast）。
  if (phase === 'done') {
    return (
      <Paper
        elevation={0}
        sx={{ px: 2, py: 1.25, borderRadius: 2, width: '100%', bgcolor: 'action.hover' }}
      >
        <Typography data-testid="copilot-action-result" sx={{ fontSize: 13.5, fontWeight: 500, lineHeight: 1.7 }}>
          {isFindingAction
            ? `已执行：${executedCount ?? targetCount} 条风险已标记为该状态`
            : `已执行：${actionName || actionId || '该动作'}（${executedCount ?? targetCount} 项）`}
        </Typography>
      </Paper>
    )
  }

  if (phase === 'cancelled') {
    return (
      <Paper
        elevation={0}
        sx={{ px: 2, py: 1.25, borderRadius: 2, width: '100%', bgcolor: 'action.hover' }}
      >
        <Typography data-testid="copilot-action-result" sx={{ fontSize: 13.5, color: 'text.secondary', lineHeight: 1.7 }}>
          已取消，不会执行此动作。
        </Typography>
      </Paper>
    )
  }

  return (
    <Paper
      elevation={0}
      variant="outlined"
      data-testid="copilot-action-card"
      sx={{
        px: 2,
        py: 1.5,
        borderRadius: 2,
        width: '100%',
        borderColor: 'warning.main',
        bgcolor: 'background.paper',
        // 过期灰态：整卡降不透明度 + 底色转灰，让「点不动」一眼可见
        ...(backendExpired === true ? { opacity: 0.78, bgcolor: 'action.disabledBackground' } : {}),
      }}
    >
      <Typography sx={{ fontSize: 14, fontWeight: 600, lineHeight: 1.5 }}>
        ⚠ 将要执行：{actionName}
      </Typography>
      {summaryText ? (
        <Typography
          data-testid="copilot-action-summary"
          sx={{
            fontSize: 14,
            fontWeight: 500,
            lineHeight: 1.7,
            mt: 0.75,
            wordBreak: 'break-word',
          }}
        >
          {summaryText}
        </Typography>
      ) : null}
      <Typography sx={{ fontSize: 12.5, color: 'text.secondary', mt: 0.5 }}>
        {isFindingAction ? `影响 ${targetCount} 条（上限 5）` : `本次执行 ${targetCount} 项`}
      </Typography>
      {isFindingAction && statusLabel ? (
        <Typography sx={{ fontSize: 12.5, color: 'text.secondary', mt: 0.25 }}>
          动作：标记为「{statusLabel}」
        </Typography>
      ) : null}
      {proposal.projectName ? (
        <Typography sx={{ fontSize: 12.5, color: 'text.secondary', mt: 0.25 }}>
          项目：{proposal.projectName}
        </Typography>
      ) : null}
      {proposal.comment ? (
        <Typography sx={{ fontSize: 12.5, color: 'text.secondary', mt: 0.25, wordBreak: 'break-word' }}>
          备注：{proposal.comment}
        </Typography>
      ) : null}
      {previewRows.length > 0 ? (
        <Box component="ul" sx={{ m: 0, mt: 0.75, pl: 2.25, color: 'text.secondary' }}>
          {previewRows.map((row, index) => (
            <Typography
              component="li"
              key={`${row.item?.findingId ?? 'item'}-${index}`}
              data-testid="copilot-action-preview-item"
              sx={{ fontSize: 12.5, lineHeight: 1.7, wordBreak: 'break-word' }}
            >
              {row.text}
            </Typography>
          ))}
        </Box>
      ) : null}

      {message ? (
        <Alert
          severity={
            phase === 'conflict' || phase === 'forbidden' || backendExpired === true
              ? 'warning'
              : 'error'
          }
          sx={{
            mt: 1,
            py: 0.25,
            px: 1,
            borderRadius: 1.5,
            fontSize: 12.5,
            alignItems: 'center',
            '& .MuiAlert-icon': { py: 0, mr: 0.75, fontSize: 18 },
            '& .MuiAlert-message': { py: 0 },
          }}
        >
          {message}
        </Alert>
      ) : null}

      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mt: 1.25 }}>
        <Typography sx={{ fontSize: 11.5, color: expired ? 'warning.main' : 'text.secondary', mr: 'auto' }}>
          {expiryHint}
        </Typography>
        <Button
          size="small"
          variant="contained"
          color="warning"
          aria-label="copilot-action-confirm"
          disabled={locked}
          onClick={handleConfirm}
          sx={{ textTransform: 'none', fontSize: 12.5, minWidth: 0, px: 1.5 }}
        >
          {phase === 'confirming' ? <CircularProgress size={12} sx={{ mr: 0.5, color: 'inherit' }} /> : null}
          {phase === 'confirming' ? '执行中…' : '确认执行'}
        </Button>
        <Button
          size="small"
          aria-label="copilot-action-cancel"
          disabled={locked}
          onClick={handleCancel}
          sx={{ textTransform: 'none', fontSize: 12.5, minWidth: 0, px: 1.5 }}
        >
          {phase === 'cancelling' ? '取消中…' : '取消'}
        </Button>
      </Box>
    </Paper>
  )
}

/**
 * Copilot 对话抽屉。
 *
 * <p>开关支持两种用法：
 * <ul>
 *   <li><b>非受控</b>（不传 props）：保持原有行为——自己在右下角渲染悬浮按钮触发；
 *       现有调用点与测试都走这条路径，行为不变。</li>
 *   <li><b>受控</b>（传 {@code open} / {@code onOpenChange}）：由外部（导航栏入口）控制，
 *       这样「功能导航栏里的 AI 助手」与悬浮按钮能驱动同一个抽屉，而不是各开一个实例。</li>
 * </ul>
 *
 * @param {object} [props] 可选
 * @param {boolean} [props.open] 受控开关；不传则内部自管
 * @param {(next: boolean) => void} [props.onOpenChange] 受控模式下状态变化的回调
 */
export default function CopilotDrawer({ open: controlledOpen, onOpenChange } = {}) {
  const [internalOpen, setInternalOpen] = useState(false)
  // 受控判断用 === undefined：显式传 false 也是"受控且关闭"，不能退化成非受控
  const open = controlledOpen === undefined ? internalOpen : controlledOpen
  const setOpen = (next) => {
    if (controlledOpen === undefined) setInternalOpen(next)
    if (onOpenChange) onOpenChange(next)
  }
  const [status, setStatus] = useState({ available: false, checked: false })
  const [view, setView] = useState('chat')
  const [messages, setMessages] = useState([])
  // 刷新后从服务端取回的待确认提案：对话历史只留 {role, content}，内联卡片随之丢失。
  const [pendingProposals, setPendingProposals] = useState([])
  const [conversationId, setConversationId] = useState(null)
  // 智能体选择（2026-12-13）：risk/compliance/remediation；null=服务端默认
  const [agentId, setAgentId] = useState(null)
  // V36 工具栏（抽屉版）：编排模式/工作区/人机协同/模型通道。与页面 (useCopilotChat)
  // 语义一致但不共享状态——两个表面本就互不串联（见 CopilotPage 头注释），各自记忆即可。
  const [mode, setMode] = useState('single')
  const [workspace, setWorkspace] = useState('')
  const [workspaces, setWorkspaces] = useState([])
  const [hitl, setHitl] = useState(true)
  const [channelId, setChannelId] = useState('')
  const [conversations, setConversations] = useState([])
  const [historyLoading, setHistoryLoading] = useState(false)
  // 输入框草稿：sessionStorage 持久化（copilot.draft.drawer），浏览器刷新后找回未发送
  // 的文字。初始值从存储回填；写入在 setInputDraft 里逐键同步（写入廉价，不设防抖）。
  const [input, setInputState] = useState(() => readCopilotDraft(COPILOT_DRAWER_DRAFT_KEY))
  const setInputDraft = (value) => {
    setInputState(value)
    writeCopilotDraft(COPILOT_DRAWER_DRAFT_KEY, value)
  }
  const clearInputDraft = () => {
    setInputState('')
    clearCopilotDraft(COPILOT_DRAWER_DRAFT_KEY)
  }
  // 待发送附件（单文件）：经 preflight 校验后展示为可移除 chip，随下一条消息一起发出
  const [attachment, setAttachment] = useState(null)
  const [sending, setSending] = useState(false)
  const [error, setError] = useState('')
  const listRef = useRef(null)
  const fileInputRef = useRef(null)
  const pathname = typeof window === 'undefined' ? '/' : window.location.pathname
  const context = useMemo(() => resolveContext(pathname), [pathname])
  const historyEnabled = Boolean(status.historyEnabled)
  // 智能体清单（后端下发）；空数组时选择器隐藏，行为等同改造前的单助手
  const agents = Array.isArray(status.agents) ? status.agents : []
  const effectiveAgent = agentId || status.defaultAgent || (agents[0]?.id ?? null)
  // V36：deep 白名单与启用通道（/status 下发）
  const deepAgents = Array.isArray(status.deepAgents) ? status.deepAgents : []
  const enabledChannels = (Array.isArray(status.model_channels) ? status.model_channels : [])
    .filter((channel) => channel && channel.enabled)
  // 分组渲染逻辑已收进 CopilotToolbar（V36）：agentGroups 经 status 原样透传给工具栏。

  useEffect(() => {
    let cancelled = false
    getCopilotStatus()
      .then((data) => {
        if (!cancelled) setStatus({ ...data, checked: true })
      })
      .catch(() => {
        if (!cancelled) setStatus({ available: false, checked: true })
      })
    // 工作区可选清单（V36）：失败静默（辅助信息，不拖垮对话）
    import('../api/client').then(({ fetchProjects }) => {
      fetchProjects()
        .then((projects) => {
          if (!cancelled) setWorkspaces(Array.isArray(projects) ? projects : [])
        })
        .catch(() => {
          if (!cancelled) setWorkspaces([])
        })
    })
    return () => {
      cancelled = true
    }
  }, [])

  // 内联在消息上的提案 id：刷新恢复的列表里若还有同一条，只渲染内联那张，避免重复。
  const inlineProposalIds = useMemo(() => {
    const ids = new Set()
    messages.forEach((item) => {
      const id = item?.proposedAction?.proposalId
      if (id) ids.add(id)
    })
    return ids
  }, [messages])

  // 追加在消息流尾部的「仍待确认」提案（按 proposalId 去重，服务端列表自身重复也只留一条）。
  const outstandingProposals = useMemo(() => {
    const seen = new Set()
    return pendingProposals.filter((item) => {
      const id = item?.proposalId
      if (!id || seen.has(id) || inlineProposalIds.has(id)) return false
      seen.add(id)
      return true
    })
  }, [pendingProposals, inlineProposalIds])

  // 「待确认」只数还没到终态的：已执行/已取消的卡片留在列表里显示结果行（不删），
  // 否则点了确认与点了取消都只看到卡片消失。
  const pendingRestoredCount = outstandingProposals.filter(
    (item) => !isSettledOutcome(item.outcome),
  ).length

  /**
   * 抽屉每次打开取一次待确认提案（只在写动作开启时）。
   *
   * 失败时**不改变已有列表、也不弹错误**：AI 被关闭/无权限/网络异常时抽屉本身仍要能提问，
   * 拉列表只是补充信息。已到终态的卡片由 {@link recordProposalOutcome} 保留在列表里显示结果，
   * 下次打开时以服务端返回为准：服务端不再返回已执行/已取消的提案，本地结果行随之清空。
   */
  useEffect(() => {
    if (!open) return undefined
    // 写动作关闭时服务端没有这三个动作端点（统一 404）：默认部署不该每次开抽屉都发一次
    // 注定失败的请求。status 还没回来时也先不发，到达后由依赖变化再触发一次。
    if (!status.actionsEnabled) return undefined
    let cancelled = false
    Promise.resolve()
      .then(() => listCopilotActions())
      .then((items) => {
        if (!cancelled) setPendingProposals(Array.isArray(items) ? items : [])
      })
      .catch(() => {
        // 静默失败：保留上一次的列表，抽屉照常可用。
      })
    return () => {
      cancelled = true
    }
  }, [open, status.actionsEnabled])

  useEffect(() => {
    if (listRef.current) listRef.current.scrollTop = listRef.current.scrollHeight
  }, [messages, outstandingProposals, sending])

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
    // 新建对话 = 放弃当前草稿（属于被重置的上下文）：输入框与存储键一并清空
    clearInputDraft()
    setAttachment(null)
    setError('')
    setView('chat')
  }, [])

  /**
   * 把动作卡片的终态写回所属消息（父级 state）。
   *
   * 抽屉关闭会卸载卡片组件，终态若只存在卡片内部，重新打开就会把「已执行」退回
   * 「将要执行」并重新允许点击——这正是本任务要防的「已做 / 未做」误导。
   */
  const recordActionOutcome = useCallback((index, outcome) => {
    setMessages((current) => current.map((item, messageIndex) => (
      messageIndex === index && item.proposedAction
        ? { ...item, proposedAction: { ...item.proposedAction, outcome } }
        : item
    )))
  }, [])

  /**
   * 把刷新恢复的卡片的终态写回列表项，而不是把它从列表里删掉。
   *
   * 删掉会让「确认执行」和「取消」变得无法区分：写终态与移出列表在同一次 React 批处理里生效，
   * 组件在渲染结果行之前就卸载了，用户只看到卡片消失。留着列表项、把 outcome 挂上去，卡片
   * 就地渲染结果行（「已执行：N 条」/「已取消，不会执行此动作」）；清空交给下一次
   * {@link listCopilotActions}——服务端此后不再返回该提案。
   */
  const recordProposalOutcome = useCallback((proposalId, outcome) => {
    if (!proposalId || !outcome) return
    setPendingProposals((current) => current.map((item) => (
      item?.proposalId === proposalId ? { ...item, outcome } : item
    )))
  }, [])

  /**
   * 切换智能体：不同角色的系统提示与工具集不同，混在同一条会话里会让
   * 历史 assistant 消息按错误口径续答；因此切换即开新对话。
   */
  const switchAgent = (nextId) => {
    if (!nextId || nextId === effectiveAgent) return
    setAgentId(nextId)
    setMessages([])
    setConversationId(null)
    // 草稿属于被丢弃的上下文：输入框与 sessionStorage 键一并清空
    clearInputDraft()
    setAttachment(null)
    setError('')
  }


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

  // 场景化建议提问：按上下文分组从提示词库轮换取批（"换一批"按钮刷新）
  const [promptOffset, setPromptOffset] = useState(0)
  const quickAsks = pickPrompts(
    context.resourceType === 'finding' ? 'finding'
      : context.resourceType === 'scan' ? 'scan'
      : context.page || 'default', promptOffset)

  /** 附件字节数 → 可读 MB（chip 提示用；与服务端 megabytes 同一格式）。 */
  function formatAttachmentSize(bytes) {
    if (!Number.isFinite(bytes) || bytes <= 0) return ''
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
  }

  /**
   * 选择附件：超限给可读错误并清空选择（客户端预检，双端同一 200MB 上限）。
   * 格式白名单由 input accept 提示（.zip/.jar/.war/.tar.gz/.tgz/.png/.jpg），
   * accept 只是选择器过滤，最终校验以大小为准。
   */
  const handleAttachmentChange = (event) => {
    const file = event.target.files && event.target.files[0]
    event.target.value = ''
    if (!file) return
    if (file.size > 200 * 1024 * 1024) {
      setError(`附件超过大小上限 200MB（当前 ${(file.size / (1024 * 1024)).toFixed(1)} MB）；大文件请到扫描中心使用直传通道上传`)
      return
    }
    setError('')
    setAttachment(file)
  }

  const handleSend = useCallback(async (text, sendAttachment) => {
    // 未显式传附件时取当前 chip（输入区发送键/建议提问都走这条路）；
    // 显式传 null（内部降级路径）则强制纯文字。
    const file = sendAttachment === undefined ? attachment : sendAttachment
    const question = (text || '').trim()
    if ((!question && !file) || sending) return
    setError('')
    setSending(true)
    // 附件消息的气泡正文：有文字用文字；纯附件时给一句可读占位（服务端历史只存文字）。
    const displayText = question || `📎 ${file?.name || '附件'}`
    const nextMessages = [...messages, {
      role: 'user',
      content: displayText,
      ...(file ? { attachment: { name: file.name, size: file.size } } : {}),
    }]
    setMessages(nextMessages)
    // 乐观清空（输入+存储键一并清）；流式/兜底都失败时按本备份恢复草稿（重试不丢字）
    setInputState('')
    clearCopilotDraft(COPILOT_DRAWER_DRAFT_KEY)
    const draftBackup = question
    setAttachment(null)
    // 工作区绑定（V36.1）：与 useCopilotChat 同一口径——选了工作区时，本条消息的
    // 资源绑定以工作区为准（覆盖页面级 none/''），否则会话永远以 none 落库、
    // 历史按项目过滤永远为空。服务端只在**新会话首问**取这两个字段；续聊按会话
    // 持久化值走，绑定不漂移（切换工作区本就开新对话，见工具栏 onWorkspaceChange）。
    const hasWorkspace = Boolean(workspace)
    const payload = buildCopilotChatPayload({
      page: pathname,
      resourceType: hasWorkspace ? 'project' : context.resourceType,
      resourceId: hasWorkspace ? workspace : context.resourceId,
      conversationId,
      question,
      agentId,
      // V36 工具栏（抽屉版）：三参语义与页面版一致
      mode,
      hitl,
      channelId,
    })
    // 流式通路（与 useCopilotChat 同一套语义）：事件实时进 timeline，
    // answer_delta 实时改气泡；带附件时走 multipart /chat/upload（SSE 同构），
    // 失败不降级旧 JSON 端点（multipart 语义无法映射）。
    const timeline = []
    let streamedAnswer = ''
    let doneEvent = null
    try {
      await (file
        ? streamCopilotChatUpload(file, payload, (event) => {
          if (!event || !event.kind) return
          if (event.kind === 'done') {
            doneEvent = event
            return
          }
          const entry = timelineEntryOf(event)
          timeline.push(entry)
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
        })
        : streamCopilotChat(payload, (event) => {
          if (!event || !event.kind) return
          if (event.kind === 'done') {
            doneEvent = event
            return
          }
          const entry = timelineEntryOf(event)
          timeline.push(entry)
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
        }))
      const done = doneEvent || {}
      const answer = String(done.answer ?? streamedAnswer ?? '')
      setMessages([...nextMessages, {
        role: 'assistant',
        content: answer,
        streaming: false,
        timeline: Array.isArray(done.process) && done.process.length
          ? done.process.filter(Boolean)
          : [...timeline],
        toolCalls: Array.isArray(done.toolCalls) ? done.toolCalls : [],
        proposedAction: done.proposedAction || null,
        ...(done.attachment != null ? { attachment: done.attachment } : {}),
        ...(done.durationMs != null ? { durationMs: done.durationMs } : {}),
      }])
      if (done.conversationId != null) setConversationId(done.conversationId)
    } catch (streamError) {
      if (file) {
        setError(streamError?.message || '附件发送失败，请稍后重试')
        setMessages(nextMessages)
        restoreDrawerDraft(draftBackup)
      } else {
        try {
          const data = await copilotChat(payload)
          setMessages([...nextMessages, {
            role: 'assistant',
            content: String(data?.answer || ''),
            streaming: false,
            timeline: [...timeline],
            toolCalls: Array.isArray(data?.toolCalls) ? data.toolCalls : [],
            proposedAction: data?.proposedAction || null,
          }])
          if (data?.conversationId) setConversationId(data.conversationId)
          setError(`流式通道中断，已用普通方式完成本次回答（${streamError?.message || '未知原因'}）`)
        } catch (err) {
          setError(err.message || 'AI 助手暂时不可用')
          setMessages(nextMessages)
          restoreDrawerDraft(draftBackup)
        }
      }
    } finally {
      setSending(false)
    }
  }, [agentId, attachment, channelId, context, conversationId, hitl, messages, mode, pathname, sending])

  /**
   * 发送失败后恢复草稿：把备份文字放回输入框与 sessionStorage（错误重试不丢字）。
   * 空串时同样走 writeCopilotDraft（其空值分支=removeItem），不会留脏键。
   */
  const restoreDrawerDraft = (value) => {
    setInputState(value)
    writeCopilotDraft(COPILOT_DRAWER_DRAFT_KEY, value)
  }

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
        <Box
          sx={{ width: DRAWER_WIDTH, maxWidth: '100vw', height: '100%', display: 'flex', flexDirection: 'column' }}
          role="region"
          aria-label="copilot-panel"
        >
          {/* 头部：品牌图标 + 标题 + 模型/上下文副标题 */}
          <Box sx={{ px: 2.5, pt: 2, pb: 1.5, display: 'flex', alignItems: 'flex-start', gap: 1.5 }}>
            {view === 'history' ? (
              <IconButton size="small" aria-label="copilot-history-back" onClick={() => setView('chat')} sx={{ width: 36, height: 36, mt: 0.25 }}>
                <ArrowBackIcon />
              </IconButton>
            ) : (
              <Box
                sx={{
                  width: 36,
                  height: 36,
                  borderRadius: 2,
                  flexShrink: 0,
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  bgcolor: 'primary.main',
                  color: 'primary.contrastText',
                }}
              >
                <SmartToyIcon sx={{ fontSize: 20 }} />
              </Box>
            )}
            <Box sx={{ flex: 1, minWidth: 0 }}>
              <Typography sx={{ fontSize: 18, fontWeight: 600, lineHeight: 1.3 }}>
                {view === 'history' ? '历史对话' : 'AI 助手'}
              </Typography>
              {view === 'chat' ? (
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, mt: 0.4, minWidth: 0 }}>
                  {status.model ? (
                    <Chip
                      size="small"
                      label={status.model}
                      sx={{ height: 22, fontSize: 12.5, fontWeight: 500, bgcolor: 'action.hover', maxWidth: 200 }}
                    />
                  ) : null}
                  <Typography noWrap sx={{ fontSize: 12.5, color: 'text.secondary' }}>
                    {describeContext(context)}
                  </Typography>
                </Box>
              ) : null}
            </Box>
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.25, ml: 0.5 }}>
              {view === 'chat' && historyEnabled ? (
                <Tooltip title="历史对话">
                  <IconButton size="small" aria-label="copilot-history" onClick={openHistory} sx={{ width: 36, height: 36 }}>
                    <HistoryIcon />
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
                      sx={{ width: 36, height: 36 }}
                    >
                      <AddCommentOutlinedIcon />
                    </IconButton>
                  </span>
                </Tooltip>
              ) : null}
              <IconButton size="small" aria-label="copilot-close" onClick={() => setOpen(false)} sx={{ width: 36, height: 36 }}>
                <CloseIcon />
              </IconButton>
            </Box>
          </Box>
           <Divider />
           {view === 'chat' ? <Divider /> : null}

          {view === 'history' ? (
            <>
              <List sx={{ flex: 1, overflowY: 'auto', px: 1.5, py: 1 }}>
                {historyLoading ? (
                  <ListItem disableGutters>
                    <CircularProgress size={18} sx={{ mr: 1.25 }} />
                    <Typography sx={{ fontSize: 13.5, color: 'text.secondary' }}>正在加载…</Typography>
                  </ListItem>
                ) : conversations.length === 0 ? (
                  <Typography sx={{ fontSize: 13.5, color: 'text.secondary', px: 1, py: 1.5, lineHeight: 1.8 }}>
                    还没有历史对话。提问后会自动保存（仅你本人可见）。
                  </Typography>
                ) : groupConversationsByProject(conversations, workspaces).map((group) => (
                  <React.Fragment key={group.key}>
                    {/* 项目组标题（未绑定组兜底 resource_type='none' 的会话） */}
                    <ListSubheader
                      disableSticky
                      data-testid={`copilot-history-section-${group.key}`}
                      sx={{ fontSize: 12, fontWeight: 600, color: 'text.secondary', lineHeight: '28px', minHeight: 28, bgcolor: 'background.paper', px: 1, borderRadius: 1 }}
                    >
                      {group.label}
                    </ListSubheader>
                    {group.conversations.map((item) => (
                      <ListItem
                        key={item.id}
                        disableGutters
                        sx={{ mb: 0.5, alignItems: 'center' }}
                        secondaryAction={(
                          <Tooltip title="删除该对话">
                            <IconButton
                              edge="end"
                              size="small"
                              aria-label={`copilot-history-delete-${item.id}`}
                              onClick={() => handleDeleteConversation(item.id)}
                              sx={{ width: 34, height: 34 }}
                            >
                              <DeleteOutlineIcon fontSize="small" />
                            </IconButton>
                          </Tooltip>
                        )}
                      >
                        <ListItemButton
                          aria-label={`copilot-conversation-${item.id}`}
                          onClick={() => openConversation(item.id)}
                          sx={{ borderRadius: 2, py: 1, pr: 6 }}
                        >
                          <Box sx={{ minWidth: 0 }}>
                            <Typography noWrap sx={{ fontSize: 14.5, fontWeight: 500, mb: 0.25 }}>
                              {item.title || '新对话'}
                            </Typography>
                            <Typography sx={{ fontSize: 12.5, color: 'text.secondary' }}>
                              {formatConversationTime(item.updatedAt)} · {item.messageCount || 0} 条消息
                            </Typography>
                          </Box>
                        </ListItemButton>
                      </ListItem>
                    ))}
                  </React.Fragment>
                ))}
              </List>
              <Divider />
              <Box sx={{ p: 2 }}>
                <Button
                  fullWidth
                  color="error"
                  aria-label="copilot-clear-all"
                  disabled={!conversations.length}
                  onClick={handleClearAll}
                  sx={{ fontSize: 14, py: 1, borderRadius: 2 }}
                >
                  清空我的全部对话
                </Button>
              </Box>
            </>
          ) : (
            <>
              <Alert
                severity="info"
                sx={{
                  mx: 2.5,
                  mt: 2,
                  py: 1,
                  px: 1.5,
                  borderRadius: 2,
                  fontSize: 13,
                  lineHeight: 1.7,
                  alignItems: 'flex-start',
                  '& .MuiAlert-icon': { py: 0.25, mr: 1 },
                  '& .MuiAlert-message': { py: 0 },
                }}
              >
                AI 生成内容仅供参考，请以平台数据与人工判断为准。回答依据当前页面对应资源的只读数据。{historyHint}
              </Alert>

              {unavailable ? (
                <Alert severity="warning" sx={{ mx: 2.5, mt: 1.5, fontSize: 13.5, borderRadius: 2 }}>
                  大模型未启用或未配置：请到「AI 大模型配置」启用 LLM 并填写 Endpoint 与 API Key 后再使用。
                </Alert>
              ) : null}

              {messages.length === 0 && outstandingProposals.length === 0 && !sending ? (
                <Box
                  sx={{
                    flex: 1,
                    display: 'flex',
                    flexDirection: 'column',
                    alignItems: 'center',
                    justifyContent: 'center',
                    textAlign: 'center',
                    gap: 1.25,
                    px: 4,
                    py: 3,
                  }}
                >
                  <Box
                    sx={{
                      width: 56,
                      height: 56,
                      borderRadius: '50%',
                      bgcolor: 'action.hover',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                    }}
                  >
                    <LightbulbOutlinedIcon sx={{ fontSize: 28, color: 'text.secondary' }} />
                  </Box>
                  <Typography sx={{ fontSize: 15.5, fontWeight: 600 }}>可以帮你解答</Typography>
                  <Typography sx={{ fontSize: 13.5, color: 'text.secondary', lineHeight: 1.8 }}>
                    解释当前风险 / 扫描结果、给出修复方向，或引导你在平台内完成操作。
                  </Typography>
                  {workspace ? (
                    <Typography
                      data-testid="copilot-workspace-binding-hint"
                      sx={{ fontSize: 12.5, color: 'primary.main', fontWeight: 500 }}
                    >
                      当前会话将关联到项目：
                      {workspaces.find((project) => String(project?.id) === workspace)?.name || `#${workspace}`}
                    </Typography>
                  ) : null}
                </Box>
              ) : (
                <List ref={listRef} sx={{ flex: 1, overflowY: 'auto', px: 2.5, py: 2 }}>
                  {messages.map((item, index) => {
                    const isUser = item.role === 'user'
                    return (
                      <ListItem key={index} disableGutters disablePadding sx={{ mb: 2, alignItems: 'flex-start', flexDirection: isUser ? 'row-reverse' : 'row', gap: 1.25 }}>
                        <Avatar
                          sx={{
                            width: 30,
                            height: 30,
                            flexShrink: 0,
                            fontSize: 13,
                            bgcolor: isUser ? 'primary.main' : 'action.hover',
                            color: isUser ? 'primary.contrastText' : 'text.secondary',
                          }}
                        >
                          {isUser ? <PersonOutlineIcon sx={{ fontSize: 18 }} /> : <SmartToyIcon sx={{ fontSize: 18 }} />}
                        </Avatar>
                        <Box
                          sx={{
                            display: 'flex',
                            flexDirection: 'column',
                            alignItems: isUser ? 'flex-end' : 'flex-start',
                            gap: 1,
                            flex: 1,
                            minWidth: 0,
                            maxWidth: '100%',
                          }}
                        >
                          <Paper
                            elevation={0}
                            sx={{
                              px: 2,
                              py: 1.5,
                              borderRadius: 2,
                              minWidth: 0,
                              maxWidth: '100%',
                              whiteSpace: 'pre-wrap',
                              wordBreak: 'break-word',
                              fontSize: 15.5,
                              lineHeight: 1.8,
                              bgcolor: isUser ? 'primary.main' : 'action.hover',
                              color: isUser ? 'primary.contrastText' : 'text.primary',
                            }}
                          >
                            {item.attachment ? (
                              <Typography
                                data-testid={`copilot-message-attachment-${index}`}
                                sx={{ fontSize: 12.5, fontWeight: 500, mb: 0.5, opacity: 0.9 }}
                              >
                                📎 {item.attachment.name}
                                {item.attachment.size
                                  ? `（${formatAttachmentSize(item.attachment.size)}）`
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
                            {Array.isArray(item.toolCalls) && item.toolCalls.length > 0 ? (
                              <Box sx={{ mt: 1, pt: 1, borderTop: '1px dashed', borderColor: 'divider' }}>
                                {item.toolCalls.map((call, callIndex) => (
                                  <Typography
                                    key={`${call?.tool || 'tool'}-${callIndex}`}
                                    sx={{ fontSize: 11.5, color: call?.ok === false ? 'warning.main' : 'text.secondary' }}
                                  >
                                    {toolCallLabel(call)}
                                  </Typography>
                                ))}
                              </Box>
                            ) : null}
                          </Paper>
                          {!isUser && item.proposedAction ? (
                            <CopilotActionCard
                              proposal={item.proposedAction}
                              // 终态只写回消息：同一条提案若也在恢复列表里，会被 inlineProposalIds
                              // 过滤掉（只渲染内联这张），不需要再从恢复列表里删一次。
                              onOutcome={(outcome) => recordActionOutcome(index, outcome)}
                            />
                          ) : null}
                        </Box>
                      </ListItem>
                    )
                  })}
                  {/* 刷新恢复的待确认提案：追加在消息流尾部，并明确是「之前发起、尚未执行」的遗留项。
                      已到终态的不从列表里删除（那会让卡片在渲染结果行前卸载），只是不再计入
                      「待确认」数量——结果行留在原地，下次打开抽屉由服务端列表清空。 */}
                  {outstandingProposals.length > 0 ? (
                    <ListItem
                      disableGutters
                      disablePadding
                      data-testid="copilot-outstanding-proposals"
                      sx={{
                        mt: messages.length ? 2 : 0,
                        mb: 1,
                        flexDirection: 'column',
                        alignItems: 'stretch',
                        gap: 1,
                      }}
                    >
                      {pendingRestoredCount > 0 ? (
                        <Box>
                          <Typography sx={{ fontSize: 12.5, fontWeight: 600, color: 'text.secondary', mb: 0.25 }}>
                            待确认的动作提案（{pendingRestoredCount}）
                          </Typography>
                          <Typography sx={{ fontSize: 12, color: 'text.secondary', lineHeight: 1.6 }}>
                            这些是之前发起、还没有确认执行的动作；刷新后仍可确认或取消。
                          </Typography>
                        </Box>
                      ) : null}
                      {outstandingProposals.map((item) => (
                        <CopilotActionCard
                          key={item.proposalId}
                          proposal={item}
                          onOutcome={(outcome) => recordProposalOutcome(item.proposalId, outcome)}
                        />
                      ))}
                    </ListItem>
                  ) : null}
                  {sending ? (
                    <ListItem disableGutters disablePadding>
                      <CircularProgress size={18} sx={{ mr: 1.25 }} />
                      <Typography sx={{ fontSize: 13.5, color: 'text.secondary' }}>正在基于当前数据思考…</Typography>
                    </ListItem>
                  ) : null}
                </List>
              )}

              {error ? (
                <Alert severity="error" sx={{ mx: 2.5, mb: 1, fontSize: 13.5, borderRadius: 2 }} onClose={() => setError('')}>
                  {error}
                </Alert>
              ) : null}

              {/* 建议提问：场景化提示词库按上下文分组轮换（copilotPrompts.js） */}
              <Box sx={{ px: 2.5, pb: 1 }}>
                <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', mb: 0.75 }}>
                  <Typography sx={{ fontSize: 12.5, color: 'text.secondary' }}>建议提问</Typography>
                  <Button
                    size="small"
                    aria-label="copilot-prompts-refresh"
                    disabled={sending || unavailable}
                    onClick={() => setPromptOffset((n) => n + 1)}
                    sx={{ textTransform: 'none', fontSize: 12, minWidth: 0, px: 1 }}
                  >
                    换一批
                  </Button>
                </Box>
                <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 0.75 }}>
                  {quickAsks.map((ask) => (
                    <Chip
                      key={ask}
                      label={ask}
                      disabled={sending || unavailable}
                      onClick={() => handleSend(ask)}
                      sx={{ height: 30, fontSize: 13, borderRadius: 1.5 }}
                    />
                  ))}
                </Box>
              </Box>

              {/* V36 工具栏：编排模式 / 工作区 / 人机协同 / 角色 / 模型通道——紧贴输入区正上方，
                  贴近对话动作发生的位置（用户反馈：原来挂在头部离输入区太远）。
                  与 CopilotPage 共用同一组件（五个字段的语义与 testid 完全一致）。 */}
              {view === 'chat' ? (
                <Box sx={{ px: 2.5, pt: 0.5 }}>
                  <CopilotToolbar
                    agents={agents}
                    agentGroups={status.agentGroups}
                    agentId={effectiveAgent}
                    onAgentChange={switchAgent}
                    mode={mode}
                    onModeChange={(next) => {
                      setMode(next)
                      // 与切角色同一理由：编排模式改变上下文语义，切换即开新对话。
                      // 草稿属于被丢弃的上下文：输入框与存储键一并清空。
                      setMessages([])
                      setConversationId(null)
                      clearInputDraft()
                      setAttachment(null)
                      setError('')
                    }}
                    deepAgents={deepAgents}
                    workspaces={workspaces}
                    workspaceValue={workspace}
                    onWorkspaceChange={(next) => {
                      setWorkspace(next)
                      setMessages([])
                      setConversationId(null)
                      // 草稿属于被丢弃的上下文：输入框与存储键一并清空
                      clearInputDraft()
                      setAttachment(null)
                      setError('')
                    }}
                    hitl={hitl}
                    onHitlChange={setHitl}
                    channels={enabledChannels}
                    channelId={channelId}
                    onChannelChange={setChannelId}
                    disabled={sending || unavailable}
                  />
                </Box>
              ) : null}

              {/* 输入区：整块聚焦高亮，正文 15px，发送键 44x44；附件按钮在输入框左侧 */}
              <Box sx={{ px: 2.5, pb: 2, pt: 0.5 }}>
                {attachment ? (
                  <Box sx={{ display: 'flex', justifyContent: 'flex-end', mb: 0.75 }}>
                    <Chip
                      data-testid="copilot-attachment-chip"
                      icon={<AttachFileIcon sx={{ fontSize: 16 }} />}
                      label={`${attachment.name}${attachment.size ? `（${formatAttachmentSize(attachment.size)}）` : ''}`}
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
                    '&:focus-within': { borderColor: 'primary.main', boxShadow: '0 0 0 3px rgba(22,119,255,0.12)' },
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
                    onChange={(event) => setInputDraft(event.target.value)}
                    onKeyDown={(event) => {
                      if (event.key === 'Enter' && !event.shiftKey) {
                        event.preventDefault()
                        handleSend(input)
                      }
                    }}
                    sx={{
                      '& .MuiInputBase-root': { fontSize: 15, lineHeight: 1.7, py: 0.75 },
                      '& .MuiInputBase-root:before, & .MuiInputBase-root:after': { display: 'none' },
                    }}
                  />
                  <Button
                    variant="contained"
                    aria-label="copilot-send"
                    disabled={sending || unavailable || (!input.trim() && !attachment)}
                    onClick={() => handleSend(input)}
                    sx={{ minWidth: 44, width: 44, height: 44, borderRadius: 2, flexShrink: 0 }}
                  >
                    <SendIcon />
                  </Button>
                </Paper>
                <Typography sx={{ fontSize: 12.5, color: 'text.secondary', mt: 0.75, textAlign: 'center' }}>
                  Enter 发送 · Shift + Enter 换行 · 可附扫描制品（≤200MB）
                </Typography>
              </Box>
            </>
          )}
        </Box>
      </Drawer>
    </>
  )
}