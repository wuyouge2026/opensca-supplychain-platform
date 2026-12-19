import React, { useEffect, useState } from 'react'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Alert from '@mui/material/Alert'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import CircularProgress from '@mui/material/CircularProgress'
import TextField from '@mui/material/TextField'
import Dialog from '@mui/material/Dialog'
import DialogTitle from '@mui/material/DialogTitle'
import DialogContent from '@mui/material/DialogContent'
import DialogActions from '@mui/material/DialogActions'
import Timeline from '@mui/lab/Timeline'
import TimelineItem from '@mui/lab/TimelineItem'
import TimelineSeparator from '@mui/lab/TimelineSeparator'
import TimelineConnector from '@mui/lab/TimelineConnector'
import TimelineContent from '@mui/lab/TimelineContent'
import TimelineDot from '@mui/lab/TimelineDot'
import { formatDateTime } from '../utils'
import {
  fetchProjectStages,
  advanceProjectStage,
  listStageEvidence,
  downloadStageEvidence,
  addStageEvidenceLink,
  addStageEvidenceFile,
} from '../api/stages'
import { Permission } from '../access/permissions'
import { usePermissions } from '../hooks/usePermissions'

/**
 * 评估阶段时间线（2026-12-18 P0 编排骨架）。
 *
 * 七阶段（建项目自动实例化）：资产接入 → 自动化检测 → 依赖治理 → SBOM 透明化 →
 * 风险定级 → 闭环处置 → 可信验证。每个阶段展示：状态 chip、负责人、起止时间、
 * dataSummary 一行（如「资产 3 · 发现 12 · 上次扫描 COMPLETED」）。
 *
 * 权限口径与 AssessmentCenter 一致：`project:edit` 可见推进控件；P0 的推进是
 * 最小状态机（开始/完成/受阻 + 打回），阶段门禁自动判定是 P1——完成动作遇到
 * 顺序不满足时后端 409，这里把可读文案展示出来。
 */
const STATUS_META = {
  PENDING: { label: '待开始', color: 'default' },
  IN_PROGRESS: { label: '进行中', color: 'primary' },
  COMPLETED: { label: '已完成', color: 'success' },
  BLOCKED: { label: '受阻', color: 'error' },
}

const DOT_COLORS = {
  PENDING: 'grey',
  IN_PROGRESS: 'primary.main',
  COMPLETED: 'success.main',
  BLOCKED: 'error.main',
}

/** dataSummary → 一行可读文案（缺数据时返回 null，不渲染该行）。 */
function describeSummary(summary) {
  if (!summary || typeof summary !== 'object') return null
  const parts = []
  if (Number.isFinite(summary.assetCount)) parts.push(`资产 ${summary.assetCount}`)
  if (Number.isFinite(summary.findingCount)) parts.push(`发现 ${summary.findingCount}`)
  if (summary.latestScanStatus) parts.push(`上次扫描 ${summary.latestScanStatus}`)
  if (Number.isFinite(summary.reachabilityFindingCount)) {
    parts.push(`可达性发现 ${summary.reachabilityFindingCount}`)
  }
  if (Number.isFinite(summary.sbomCount)) parts.push(`SBOM 记录 ${summary.sbomCount}`)
  if (Number.isFinite(summary.reportCount)) parts.push(`报告 ${summary.reportCount}`)
  if (Number.isFinite(summary.planOpenCount) || Number.isFinite(summary.planDoneCount)) {
    parts.push(`整改中 ${summary.planOpenCount ?? 0} · 已完成 ${summary.planDoneCount ?? 0}`)
  }
  if (Number.isFinite(summary.retestCount)) parts.push(`复测 ${summary.retestCount}`)
  // 哈希未留档时后端给可读口径（null + note），原样展示；留档时展示前 16 位
  if (!summary.artifactSha256 && summary.note) return summary.note
  if (summary.artifactSha256) parts.push(`制品 SHA-256 ${String(summary.artifactSha256).slice(0, 16)}…`)
  return parts.length > 0 ? parts.join(' · ') : null
}

/**
 * 哈希未留档的可读口径行（后端 dataSummary 给 null + note）：独立渲染为弱化文字。
 */
function isDeferredHashNote(summary) {
  return Boolean(summary && !summary.artifactSha256 && summary.note)
}

/**
 * 单阶段推进按钮组（P0 最小状态机 + P1 数据门禁）：
 * PENDING → 开始；IN_PROGRESS → 标记完成 / 标记受阻；BLOCKED → 解除受阻；
 * COMPLETED 为终态，不再提供按钮。owner/note 经对话框随手留痕。
 * 「标记完成」遇数据门禁未过（409 gate）时把失败规则整列渲染在阶段行错误区。
 */
function StageActions({ projectId, stage, onAdvanced, onNotify }) {
  const [busy, setBusy] = useState(false)
  const [dialogOpen, setDialogOpen] = useState(false)
  const [pendingStatus, setPendingStatus] = useState('')
  const [note, setNote] = useState('')
  const [owner, setOwner] = useState('')
  const [gateFailures, setGateFailures] = useState(null)

  const run = async (status, extra = {}) => {
    setBusy(true)
    setGateFailures(null)
    try {
      await advanceProjectStage(projectId, stage.stageNo, {
        status,
        owner: extra.owner,
        note: extra.note,
      })
      setDialogOpen(false)
      setNote('')
      setOwner('')
      onAdvanced()
    } catch (err) {
      // 门禁 409：整列渲染失败规则（api/stages.js 已把 body.gate 提到 err.gate）
      if (err.gate && Array.isArray(err.gate.failures) && err.gate.failures.length > 0) {
        setGateFailures(err.gate.failures)
      }
      onNotify(err.message || '推进失败')
    } finally {
      setBusy(false)
    }
  }

  const openDialog = (status) => {
    setPendingStatus(status)
    setDialogOpen(true)
  }

  if (stage.status === 'COMPLETED') return null

  const buttons = []
  if (stage.status === 'PENDING' || stage.status === 'BLOCKED') {
    buttons.push(
      <Button key="start" size="small" variant="outlined" disabled={busy}
        data-testid={`project-stage-start-${stage.stageNo}`}
        onClick={() => run('IN_PROGRESS')}>
        {stage.status === 'BLOCKED' ? '解除受阻' : '开始'}
      </Button>,
    )
  }
  if (stage.status === 'IN_PROGRESS') {
    buttons.push(
      <Button key="done" size="small" variant="contained" color="success" disabled={busy}
        data-testid={`project-stage-complete-${stage.stageNo}`}
        onClick={() => openDialog('COMPLETED')}>
        标记完成
      </Button>,
      <Button key="block" size="small" variant="outlined" color="error" disabled={busy}
        data-testid={`project-stage-block-${stage.stageNo}`}
        onClick={() => openDialog('BLOCKED')}>
        标记受阻
      </Button>,
    )
  }

  return (
    <Box sx={{ display: 'flex', gap: 1, mt: 1, flexWrap: 'wrap' }}>
      {buttons}
      {gateFailures && (
        <Alert severity="error" sx={{ mt: 1, width: '100%' }}
          onClose={() => setGateFailures(null)}
          data-testid={`stage-gate-failures-${stage.stageNo}`}>
          <Typography variant="caption" sx={{ fontWeight: 600 }}>
            阶段准出条件未通过
          </Typography>
          {gateFailures.map((f, i) => (
            <Typography key={i} variant="caption" sx={{ display: 'block' }}
              data-testid={`stage-gate-failure-rule-${i}`}>
              {`· ${f.message || f.rule}`}
            </Typography>
          ))}
        </Alert>
      )}
      <Dialog open={dialogOpen} onClose={() => !busy && setDialogOpen(false)} maxWidth="xs" fullWidth>
        <DialogTitle>
          {pendingStatus === 'COMPLETED' ? '标记阶段完成' : '标记阶段受阻'}（{stage.stageName}）
        </DialogTitle>
        <DialogContent>
          <TextField
            size="small" fullWidth margin="dense" label="负责人（可选）"
            value={owner} onChange={(e) => setOwner(e.target.value)}
            inputProps={{ 'data-testid': `project-stage-owner-input-${stage.stageNo}` }}
          />
          <TextField
            size="small" fullWidth margin="dense" multiline minRows={2} label="备注（可选）"
            value={note} onChange={(e) => setNote(e.target.value)}
            inputProps={{ 'data-testid': `project-stage-note-input-${stage.stageNo}` }}
          />
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setDialogOpen(false)} disabled={busy}>取消</Button>
          <Button variant="contained" disabled={busy}
            onClick={() => run(pendingStatus, { owner: owner || undefined, note: note || undefined })}>
            确认
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  )
}

/** 上传型证据的对象键前缀（MinIO evidence/ 分层）；其余按链接型处理。 */
const UPLOAD_EVIDENCE_PREFIX = 'evidence/'

function isUploadEvidence(fileOrLink) {
  return typeof fileOrLink === 'string' && fileOrLink.startsWith(UPLOAD_EVIDENCE_PREFIX)
}

function evidenceFileName(fileOrLink, id) {
  if (typeof fileOrLink !== 'string') return `evidence-${id}`
  const tail = fileOrLink.split('/').filter(Boolean).pop()
  return tail || `evidence-${id}`
}

function isHttpLink(value) {
  return typeof value === 'string' && /^https?:\/\//i.test(value)
}

/**
 * 阶段证据区（P3，2026-12-19）：每个阶段行可展开列出证据。
 * 上传型（fileOrLink 以 evidence/ 开头）给「下载」按钮（blob 下载带 Authorization）；
 * 链接型给「打开链接」；有 project:edit 时可手工登记链接。
 */
function StageEvidence({ projectId, stageNo, canEdit, onNotify }) {
  const [open, setOpen] = useState(false)
  const [items, setItems] = useState([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [link, setLink] = useState('')
  const [description, setDescription] = useState('')
  const [busy, setBusy] = useState(false)

  const load = () => {
    setLoading(true)
    setError('')
    listStageEvidence(projectId, stageNo)
      .then((result) => setItems(Array.isArray(result?.items) ? result.items : []))
      .catch((err) => setError(err.message || '证据加载失败'))
      .finally(() => setLoading(false))
  }

  const toggle = () => {
    const next = !open
    setOpen(next)
    if (next) load()
  }

  const handleDownload = async (item) => {
    try {
      await downloadStageEvidence(
        projectId, stageNo, item.id, evidenceFileName(item.fileOrLink, item.id))
    } catch (err) {
      onNotify?.(err.message || '证据下载失败')
    }
  }

  const handleAddLink = async () => {
    if (!link.trim()) {
      onNotify?.('链接不能为空')
      return
    }
    setBusy(true)
    try {
      await addStageEvidenceLink(projectId, stageNo, {
        link: link.trim(),
        description: description.trim() || undefined,
      })
      setLink('')
      setDescription('')
      load()
    } catch (err) {
      onNotify?.(err.message || '证据登记失败')
    } finally {
      setBusy(false)
    }
  }

  const handleUploadFile = async (event) => {
    const file = event.target.files?.[0]
    // 清空 input.value 以便同一路径可重复选择同一文件
    event.target.value = ''
    if (!file) return
    setBusy(true)
    try {
      await addStageEvidenceFile(projectId, stageNo, file,
        description.trim() || undefined)
      setDescription('')
      load()
    } catch (err) {
      onNotify?.(err.message || '证据上传失败')
    } finally {
      setBusy(false)
    }
  }

  return (
    <Box sx={{ mt: 1 }}>
      <Button size="small" variant="text" onClick={toggle}
        data-testid={`project-stage-evidence-toggle-${stageNo}`}>
        {open ? '收起证据' : '证据'}
      </Button>
      {open && (
        <Box data-testid={`project-stage-evidence-panel-${stageNo}`} sx={{ mt: 1, pl: 1 }}>
          {loading && <CircularProgress size={16} />}
          {error && (
            <Alert severity="error" data-testid={`project-stage-evidence-error-${stageNo}`}>
              {error}
            </Alert>
          )}
          {!loading && !error && items.length === 0 && (
            <Typography variant="caption" sx={{ color: 'text.secondary' }}
              data-testid={`project-stage-evidence-empty-${stageNo}`}>
              暂无证据
            </Typography>
          )}
          {items.map((item) => {
            const upload = isUploadEvidence(item.fileOrLink)
            return (
              <Box key={item.id} sx={{ py: 0.5 }}
                data-testid={`project-stage-evidence-item-${stageNo}-${item.id}`}>
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
                  <Chip size="small" label={item.evidenceType}
                    data-testid={`project-stage-evidence-type-${stageNo}-${item.id}`} />
                  <Typography variant="caption" sx={{ wordBreak: 'break-all' }}
                    data-testid={`project-stage-evidence-file-${stageNo}-${item.id}`}>
                    {item.fileOrLink}
                  </Typography>
                  {upload ? (
                    <Button size="small" variant="outlined"
                      data-testid={`project-stage-evidence-download-${stageNo}-${item.id}`}
                      onClick={() => handleDownload(item)}>
                      下载
                    </Button>
                  ) : isHttpLink(item.fileOrLink) ? (
                    <Button size="small" variant="outlined" component="a"
                      href={item.fileOrLink} target="_blank" rel="noopener noreferrer"
                      data-testid={`project-stage-evidence-open-${stageNo}-${item.id}`}>
                      打开链接
                    </Button>
                  ) : null}
                </Box>
                {item.description && (
                  <Typography variant="caption" sx={{ display: 'block', color: 'text.secondary' }}>
                    {item.description}
                  </Typography>
                )}
                <Typography variant="caption" sx={{ display: 'block', color: 'text.disabled' }}>
                  {`${item.createdBy || '—'}${item.createdAt ? ` · ${formatDateTime(item.createdAt)}` : ''}`}
                </Typography>
              </Box>
            )
          })}
          {canEdit && (
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mt: 1, flexWrap: 'wrap' }}>
              <TextField size="small" label="证据链接" value={link}
                onChange={(e) => setLink(e.target.value)}
                inputProps={{ 'data-testid': `project-stage-evidence-link-input-${stageNo}` }} />
              <TextField size="small" label="说明（可选）" value={description}
                onChange={(e) => setDescription(e.target.value)}
                inputProps={{ 'data-testid': `project-stage-evidence-desc-input-${stageNo}` }} />
              <Button size="small" variant="contained" disabled={busy}
                data-testid={`project-stage-evidence-add-${stageNo}`}
                onClick={handleAddLink}>
                登记链接
              </Button>
              <Button size="small" variant="outlined" component="label" disabled={busy}
                data-testid={`project-stage-evidence-upload-${stageNo}`}>
                上传文件
                <input type="file" hidden data-testid={`project-stage-evidence-file-input-${stageNo}`}
                  onChange={handleUploadFile} />
              </Button>
            </Box>
          )}
        </Box>
      )}
    </Box>
  )
}

export default function ProjectStageTimeline({ projectId }) {
  const { has, loading: permissionsLoading } = usePermissions()
  const canEdit = !permissionsLoading && has(Permission.PROJECT_EDIT)
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  const load = () => {
    setLoading(true)
    setError('')
    fetchProjectStages(projectId)
      .then((result) => setData(result))
      .catch((err) => setError(err.message || '阶段时间线加载失败'))
      .finally(() => setLoading(false))
  }

  useEffect(() => {
    let mounted = true
    setLoading(true)
    fetchProjectStages(projectId)
      .then((result) => { if (mounted) setData(result) })
      .catch((err) => { if (mounted) setError(err.message || '阶段时间线加载失败') })
      .finally(() => { if (mounted) setLoading(false) })
    return () => { mounted = false }
  }, [projectId])

  if (loading && !data) {
    return (
      <Box sx={{ display: 'flex', justifyContent: 'center', py: 4 }} data-testid="project-stage-loading">
        <CircularProgress size={28} />
      </Box>
    )
  }
  if (error) {
    return <Alert severity="error" sx={{ mt: 1 }} data-testid="project-stage-error">{error}</Alert>
  }
  if (!data || !Array.isArray(data.items)) return null

  return (
    <Box data-testid="project-stage-timeline">
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 1 }}>
        <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
          评估七阶段（建项目自动实例化；阶段完成需通过数据门禁判定）
        </Typography>
      </Box>
      {notice && (
        <Alert severity="warning" sx={{ mb: 1 }} onClose={() => setNotice('')} data-testid="project-stage-notice">
          {notice}
        </Alert>
      )}
      <Timeline sx={{ p: 0, m: 0 }}>
        {data.items.map((stage, index) => {
          const meta = STATUS_META[stage.status] || STATUS_META.PENDING
          const summaryLine = describeSummary(stage.dataSummary)
          return (
            <TimelineItem key={stage.stageNo} sx={{ '&::before': { display: 'none' } }}
              data-testid={`project-stage-item-${stage.stageNo}`}>
              <TimelineSeparator>
                <TimelineDot sx={{ bgcolor: DOT_COLORS[stage.status] || 'grey', m: 0 }} />
                {index < data.items.length - 1 && <TimelineConnector />}
              </TimelineSeparator>
              <TimelineContent sx={{ py: 0, px: 2, mb: 2 }}>
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
                  <Typography variant="body2" sx={{ fontWeight: 600 }}>
                    {/* 阶段名单独成节点：测试与屏幕阅读器都能精确命中阶段名 */}
                    {`${stage.stageNo}. `}
                    <Box component="span">{stage.stageName}</Box>
                  </Typography>
                  <Chip size="small" color={meta.color} label={meta.label}
                    data-testid="project-stage-status-chip" />
                  {/* 回环标记（P1，只读派生）：阶段关闭后又跑过扫描，完成结论建立在旧数据上 */}
                  {stage.reopened === true && (
                    <Chip size="small" color="warning" variant="outlined"
                      label="🔄 回环待复核"
                      title={stage.reopenReason || '检测到更新的扫描任务'}
                      data-testid={`stage-reopen-badge-${stage.stageNo}`} />
                  )}
                  {stage.owner && (
                    <Chip size="small" variant="outlined" label={stage.owner}
                      data-testid={`project-stage-owner-${stage.stageNo}`} />
                  )}
                </Box>
                {(stage.startedAt || stage.completedAt) && (
                  <Typography variant="caption" sx={{ display: 'block', color: 'text.secondary' }}>
                    {stage.startedAt ? `开始 ${formatDateTime(stage.startedAt)}` : ''}
                    {stage.completedAt ? ` · 完成 ${formatDateTime(stage.completedAt)}` : ''}
                  </Typography>
                )}
                {isDeferredHashNote(stage.dataSummary) ? (
                  <Typography variant="caption" sx={{ display: 'block', color: 'text.disabled' }}>
                    {stage.dataSummary.note}
                  </Typography>
                ) : summaryLine ? (
                  <Typography variant="caption" sx={{ display: 'block', color: 'text.secondary' }}
                    data-testid={`project-stage-summary-${stage.stageNo}`}>
                    {summaryLine}
                  </Typography>
                ) : null}
                {stage.note && (
                  <Typography variant="caption" sx={{ display: 'block', color: 'text.secondary' }}>
                    备注: <Box component="span">{stage.note}</Box>
                  </Typography>
                )}
                {canEdit && (
                  <StageActions
                    projectId={projectId}
                    stage={stage}
                    onAdvanced={load}
                    onNotify={setNotice}
                  />
                )}
                <StageEvidence
                  projectId={projectId}
                  stageNo={stage.stageNo}
                  canEdit={canEdit}
                  onNotify={setNotice}
                />
              </TimelineContent>
            </TimelineItem>
          )
        })}
      </Timeline>
    </Box>
  )
}
