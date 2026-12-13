import React, { useCallback, useEffect, useState } from 'react'
import { usePermissions } from '../hooks/usePermissions'
import { useSearchParams } from 'react-router-dom'
import Alert from '@mui/material/Alert'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import CircularProgress from '@mui/material/CircularProgress'
import Dialog from '@mui/material/Dialog'
import DialogActions from '@mui/material/DialogActions'
import DialogContent from '@mui/material/DialogContent'
import DialogTitle from '@mui/material/DialogTitle'
import Divider from '@mui/material/Divider'
import IconButton from '@mui/material/IconButton'
import Paper from '@mui/material/Paper'
import Tab from '@mui/material/Tab'
import Tabs from '@mui/material/Tabs'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import TextField from '@mui/material/TextField'
import Tooltip from '@mui/material/Tooltip'
import Typography from '@mui/material/Typography'
import DeleteOutlineIcon from '@mui/icons-material/DeleteOutline'
import {
  deleteRemediationDraft,
  fetchFindingDetail,
  getRemediationDraft,
  getRemediationStatus,
  listRemediationDrafts,
  reviewRemediationDraft,
  updateRemediationDraft,
} from '../api/client'
import { formatDateTime } from '../utils'

/** 草稿状态展示口径。 */
export const STATUS_META = {
  DRAFT: { label: '待审核', color: 'var(--os-accent)', bg: '#E6F7FF' },
  APPROVED: { label: '已认可', color: '#389E0D', bg: '#F6FFED' },
  REJECTED: { label: '已驳回', color: '#CF1322', bg: '#FFF1F0' },
  SUPERSEDED: { label: '已被新稿取代', color: '#8C8C8C', bg: '#FAFAFA' },
}

const FILTERS = [
  { value: 'DRAFT', label: '待审核' },
  { value: 'APPROVED', label: '已认可' },
  { value: 'REJECTED', label: '已驳回' },
  { value: '', label: '全部' },
]

/**
 * 依据是否已过期（草稿生成后 finding 被复核/复测改动过）。
 *
 * @returns 过期说明；无法判断时返回空串（取不到不影响审核）
 */
export async function resolveStaleWarning(draft) {
  if (!draft || !draft.findingId || !draft.findingUpdatedAt) return ''
  try {
    const finding = await fetchFindingDetail(draft.findingId)
    const current = finding?.updatedAt
    if (!current) return ''
    const changed = new Date(current).getTime() !== new Date(draft.findingUpdatedAt).getTime()
    return changed
      ? '该风险发现在这份草稿生成之后已被更新（如复核/复测），草稿依据可能已过期，请以最新数据为准。'
      : ''
  } catch {
    // 取不到当前发现（可能已被删除）：不影响审核，只是不做过期提示
    return ''
  }
}

/**
 * AI 修复建议草稿箱（草稿域）。
 *
 * 设计要点：
 * - **审核不回写业务数据**：认可/驳回只改草稿自身状态，风险发现的状态不受影响（界面已明确提示）；
 * - 正文以文本节点渲染（React 默认转义），**不注入 HTML**；
 * - 草稿永久携带来源（模型名/提示词版本/生成时间），"AI 生成需人工确认"不可省略；
 * - 功能关闭或大模型未配置时给出明确空态，不显示可点的"生成"入口。
 */
export default function RemediationDrafts() {
  const [searchParams, setSearchParams] = useSearchParams()
  const [status, setStatus] = useState({ checked: false, enabled: true, available: true })
  const { has, loading: permissionsLoading } = usePermissions()
  // remediation:draft：草稿的编辑/保存/批准/驳回（fail-closed）
  const canManageDraft = !permissionsLoading && has('remediation:draft')
  const [filter, setFilter] = useState('DRAFT')
  const [items, setItems] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  const [detail, setDetail] = useState(null)
  const [detailLoading, setDetailLoading] = useState(false)
  const [staleWarning, setStaleWarning] = useState('')
  const [editing, setEditing] = useState(false)
  const [draftText, setDraftText] = useState('')
  const [reviewComment, setReviewComment] = useState('')
  const [busy, setBusy] = useState(false)

  const draftId = searchParams.get('draft')

  useEffect(() => {
    let cancelled = false
    getRemediationStatus()
      .then((data) => {
        if (!cancelled) setStatus({ ...data, checked: true })
      })
      .catch(() => {
        if (!cancelled) setStatus({ checked: true, enabled: true, available: false })
      })
    return () => {
      cancelled = true
    }
  }, [])

  const refresh = useCallback(async () => {
    setLoading(true)
    try {
      const list = await listRemediationDrafts({ status: filter || undefined, limit: 50 })
      setItems(list)
      setError('')
    } catch (err) {
      setError(err.message || '草稿列表加载失败')
      setItems([])
    } finally {
      setLoading(false)
    }
  }, [filter])

  useEffect(() => {
    refresh()
  }, [refresh])

  const openDraft = useCallback(async (id) => {
    setDetailLoading(true)
    setError('')
    try {
      const data = await getRemediationDraft(id)
      setDetail(data)
      setDraftText(data?.content || '')
      setReviewComment('')
      setEditing(false)
      setStaleWarning(await resolveStaleWarning(data))
    } catch (err) {
      setError(err.message || '草稿详情加载失败')
      setDetail(null)
    } finally {
      setDetailLoading(false)
    }
  }, [])

  useEffect(() => {
    if (draftId) openDraft(draftId)
  }, [draftId, openDraft])

  const closeDetail = useCallback(() => {
    setDetail(null)
    setStaleWarning('')
    setEditing(false)
    const next = new URLSearchParams(searchParams)
    next.delete('draft')
    setSearchParams(next, { replace: true })
  }, [searchParams, setSearchParams])

  const handleSaveContent = async () => {
    if (!detail) return
    setBusy(true)
    try {
      const updated = await updateRemediationDraft(detail.id, draftText)
      setDetail(updated)
      setDraftText(updated?.content || '')
      setEditing(false)
      await refresh()
    } catch (err) {
      setError(err.message || '保存失败')
    } finally {
      setBusy(false)
    }
  }

  const handleReview = async (decision) => {
    if (!detail) return
    const verb = decision === 'APPROVE' ? '认可' : '驳回'
    if (!window.confirm(`确定${verb}这份修复建议草稿？该操作只改变草稿状态，不会改变风险发现的状态。`)) return
    setBusy(true)
    try {
      const updated = await reviewRemediationDraft(detail.id, decision, reviewComment)
      setDetail(updated)
      setReviewComment('')
      await refresh()
    } catch (err) {
      setError(err.message || `${verb}失败`)
    } finally {
      setBusy(false)
    }
  }

  const handleDelete = async () => {
    if (!detail) return
    if (!window.confirm('删除这份草稿？删除后不可恢复。')) return
    setBusy(true)
    try {
      await deleteRemediationDraft(detail.id)
      closeDetail()
      await refresh()
    } catch (err) {
      setError(err.message || '删除失败')
    } finally {
      setBusy(false)
    }
  }

  const isDraftState = detail?.status === 'DRAFT'

  return (
    <Box>
      <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', mb: 2 }}>
        <Box>
          <Typography variant="h5" sx={{ fontWeight: 600 }}>修复建议草稿</Typography>
          <Typography variant="body2" sx={{ color: 'text.secondary', mt: 0.5 }}>
            由 AI 生成、需人工审核的修复建议。草稿与业务数据相互隔离：审核不会改变风险发现的状态。
          </Typography>
        </Box>
      </Box>

      {status.checked && !status.enabled ? (
        <Alert severity="info" sx={{ mb: 2 }}>
          该功能已关闭（OPENSCA_REMEDIATION_ENABLED=false）。
        </Alert>
      ) : status.checked && !status.llmAvailable ? (
        <Alert severity="warning" sx={{ mb: 2 }}>
          大模型未启用或未配置：请到「AI 大模型配置」启用 LLM 并填写 Endpoint 与 API Key 后再生成草稿。
        </Alert>
      ) : null}

      {error ? <Alert severity="error" sx={{ mb: 2 }} onClose={() => setError('')}>{error}</Alert> : null}

      <Tabs value={filter} onChange={(_, value) => setFilter(value)} sx={{ mb: 2 }}>
        {FILTERS.map((item) => (
          <Tab key={item.value || 'all'} value={item.value} label={item.label} sx={{ textTransform: 'none' }} />
        ))}
      </Tabs>

      <TableContainer component={Paper} sx={{ borderRadius: 2 }}>
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell>标题</TableCell>
              <TableCell>组件</TableCell>
              <TableCell>严重度</TableCell>
              <TableCell>状态</TableCell>
              <TableCell>来源模型</TableCell>
              <TableCell>更新时间</TableCell>
              <TableCell align="right">操作</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {loading ? (
              <TableRow>
                <TableCell colSpan={7} align="center" sx={{ py: 4 }}>
                  <CircularProgress size={22} />
                </TableCell>
              </TableRow>
            ) : items.length === 0 ? (
              <TableRow>
                <TableCell colSpan={7} align="center" sx={{ py: 4, color: 'text.secondary' }}>
                  暂无草稿。到「风险中心 → 风险详情」点击「生成修复建议草稿」。
                </TableCell>
              </TableRow>
            ) : items.map((item) => {
              const meta = STATUS_META[item.status] || { label: item.status, color: '#8C8C8C', bg: '#FAFAFA' }
              return (
                <TableRow
                  key={item.id}
                  hover
                  aria-label={`remediation-draft-row-${item.id}`}
                  sx={{ cursor: 'pointer' }}
                  onClick={() => setSearchParams({ draft: String(item.id) })}
                >
                  <TableCell sx={{ maxWidth: 280 }}>
                    <Typography variant="body2" noWrap>{item.title || '（无标题）'}</Typography>
                  </TableCell>
                  <TableCell><Typography variant="body2">{item.component || '--'}</Typography></TableCell>
                  <TableCell><Typography variant="body2">{item.severity || '--'}</Typography></TableCell>
                  <TableCell>
                    <Chip size="small" label={meta.label} sx={{ color: meta.color, bgcolor: meta.bg, fontWeight: 600, fontSize: 11 }} />
                  </TableCell>
                  <TableCell><Typography variant="caption" sx={{ color: 'text.secondary' }}>{item.model || '--'}</Typography></TableCell>
                  <TableCell><Typography variant="caption" sx={{ color: 'text.secondary' }}>{item.updatedAt ? formatDateTime(item.updatedAt) : '--'}</Typography></TableCell>
                  <TableCell align="right">
                    <Tooltip title="查看详情">
                      <Button size="small" sx={{ textTransform: 'none' }} onClick={(e) => { e.stopPropagation(); setSearchParams({ draft: String(item.id) }) }}>
                        查看
                      </Button>
                    </Tooltip>
                  </TableCell>
                </TableRow>
              )
            })}
          </TableBody>
        </Table>
      </TableContainer>

      <Dialog open={Boolean(detail) || detailLoading} onClose={closeDetail} maxWidth="md" fullWidth>
        <DialogTitle sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <span>修复建议草稿 {detail ? `#${detail.id}` : ''}</span>
          {detail ? (
            <IconButton size="small" aria-label="remediation-delete" onClick={handleDelete} disabled={busy}>
              <DeleteOutlineIcon fontSize="small" />
            </IconButton>
          ) : null}
        </DialogTitle>
        <DialogContent dividers>
          {detailLoading && !detail ? (
            <Box sx={{ display: 'flex', justifyContent: 'center', py: 4 }}><CircularProgress size={24} /></Box>
          ) : detail ? (
            <>
              <Alert severity="info" sx={{ mb: 2, fontSize: 12 }}>
                以下内容由 AI 生成，仅供参考，须经人工审核后才可作为修复工作的依据。审核不会把内容写入风险发现、
                复核记录或报告，也不会改变本风险的状态。
              </Alert>

              {staleWarning ? <Alert severity="warning" sx={{ mb: 2, fontSize: 12 }}>{staleWarning}</Alert> : null}

              <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap', mb: 2 }}>
                {STATUS_META[detail.status] ? (
                  <Chip
                    size="small"
                    label={STATUS_META[detail.status].label}
                    sx={{ color: STATUS_META[detail.status].color, bgcolor: STATUS_META[detail.status].bg, fontWeight: 600 }}
                  />
                ) : null}
                {detail.component ? <Chip size="small" variant="outlined" label={detail.component} /> : null}
                {detail.severity ? <Chip size="small" variant="outlined" label={`严重度 ${detail.severity}`} /> : null}
                {detail.model ? <Chip size="small" variant="outlined" label={`模型 ${detail.model}`} /> : null}
                {detail.promptVersion ? <Chip size="small" variant="outlined" label={`提示词 ${detail.promptVersion}`} /> : null}
                {detail.source === 'HUMAN_EDITED' ? <Chip size="small" color="warning" label="已人工修改" /> : null}
              </Box>

              <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block', mb: 1 }}>
                生成时间 {detail.createdAt ? formatDateTime(detail.createdAt) : '--'}
                {detail.findingUpdatedAt ? ` · 依据发现版本 ${formatDateTime(detail.findingUpdatedAt)}` : ''}
              </Typography>

              <Divider sx={{ mb: 2 }} />

              {editing ? (
                <TextField
                  fullWidth
                  multiline
                  minRows={10}
                  value={draftText}
                  onChange={(e) => setDraftText(e.target.value)}
                  inputProps={{ 'aria-label': 'remediation-content' }}
                />
              ) : (
                <Paper
                  elevation={0}
                  aria-label="remediation-content"
                  sx={{ p: 2, bgcolor: 'action.hover', borderRadius: 2, whiteSpace: 'pre-wrap', fontSize: 13.5, lineHeight: 1.8 }}
                >
                  {detail.content}
                </Paper>
              )}

              {isDraftState ? (
                <Box sx={{ mt: 2 }}>
                  <TextField
                    fullWidth
                    size="small"
                    label="审核意见（可选）"
                    value={reviewComment}
                    onChange={(e) => setReviewComment(e.target.value)}
                    inputProps={{ 'aria-label': 'remediation-review-comment' }}
                  />
                </Box>
              ) : (
                <Alert severity={detail.status === 'APPROVED' ? 'success' : 'info'} sx={{ mt: 2, fontSize: 12 }}>
                  已由 {detail.reviewedBy || '--'} 于 {detail.reviewedAt ? formatDateTime(detail.reviewedAt) : '--'} 处理
                  {detail.reviewComment ? `：${detail.reviewComment}` : ''}
                </Alert>
              )}
            </>
          ) : null}
        </DialogContent>
        <DialogActions>
          {detail && isDraftState ? (
            <>
              {editing ? (
                <>
                  <Button onClick={() => { setEditing(false); setDraftText(detail.content || '') }} disabled={busy}>取消</Button>
                  {canManageDraft && (
<Button aria-label="remediation-save" variant="contained" onClick={handleSaveContent} disabled={busy}>
                    保存修改
                  </Button>
)}
                </>
              ) : (
                <>
                  {canManageDraft && (
<Button aria-label="remediation-edit" onClick={() => setEditing(true)} disabled={busy}>修改正文</Button>
)}
                  {canManageDraft && (
<Button aria-label="remediation-reject" color="error" onClick={() => handleReview('REJECT')} disabled={busy}>
                    驳回
                  </Button>
)}
                  {canManageDraft && (
<Button aria-label="remediation-approve" variant="contained" onClick={() => handleReview('APPROVE')} disabled={busy}>
                    认可
                  </Button>
)}
                </>
              )}
            </>
          ) : (
            <Button onClick={closeDetail}>关闭</Button>
          )}
        </DialogActions>
      </Dialog>
    </Box>
  )
}