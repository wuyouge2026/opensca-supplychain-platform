import React, { useEffect, useMemo, useState } from 'react'
import Alert from '@mui/material/Alert'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Checkbox from '@mui/material/Checkbox'
import Chip from '@mui/material/Chip'
import CircularProgress from '@mui/material/CircularProgress'
import Dialog from '@mui/material/Dialog'
import DialogActions from '@mui/material/DialogActions'
import DialogContent from '@mui/material/DialogContent'
import DialogTitle from '@mui/material/DialogTitle'
import FormControl from '@mui/material/FormControl'
import FormControlLabel from '@mui/material/FormControlLabel'
import InputLabel from '@mui/material/InputLabel'
import MenuItem from '@mui/material/MenuItem'
import Paper from '@mui/material/Paper'
import Select from '@mui/material/Select'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import TextField from '@mui/material/TextField'
import Typography from '@mui/material/Typography'
import { fetchProjects } from '../api/client'
import {
  changeRemediationPlanStatus,
  createRemediationPlan,
  listRemediationPlans,
  updateRemediationPlan,
} from '../api/remediation'
import { usePermissions } from '../hooks/usePermissions'

/** 整改策略中文标签；未知值原样回显，避免把枚举信息吞掉。 */
export const STRATEGY_LABELS = {
  MITIGATE: '缓解',
  ACCEPT: '接受',
  TRANSFER: '转移',
  AVOID: '避免',
}

/** 整改状态中文标签。 */
export const STATUS_LABELS = {
  OPEN: '待开始',
  IN_PROGRESS: '进行中',
  DONE: '已完成',
  VERIFIED: '已验证',
  CLOSED: '已关闭',
}

/** 状态机由后端强制；前端只提供允许的下一状态，终态没有出边。 */
export const NEXT_STATUSES = {
  OPEN: ['IN_PROGRESS'],
  IN_PROGRESS: ['DONE'],
  DONE: ['VERIFIED', 'IN_PROGRESS'],
  VERIFIED: ['CLOSED'],
  CLOSED: [],
}

const STRATEGIES = ['MITIGATE', 'ACCEPT', 'TRANSFER', 'AVOID']
const STATUS_ORDER = ['OPEN', 'IN_PROGRESS', 'DONE', 'VERIFIED', 'CLOSED']
const STATUS_COLORS = {
  OPEN: 'default',
  IN_PROGRESS: 'info',
  DONE: 'success',
  VERIFIED: 'primary',
  CLOSED: 'default',
}
const VERIFICATION_REQUIRED = new Set(['DONE', 'VERIFIED'])
const OVERDUE_EXEMPT = new Set(['DONE', 'VERIFIED', 'CLOSED'])

const EMPTY_RESULT = { items: [], total: 0, byStatus: {}, overdue: 0, matched: 0 }

function normalizeStatus(value) {
  return String(value || '').trim().toUpperCase()
}

function statusLabel(value) {
  const key = normalizeStatus(value)
  return STATUS_LABELS[key] || value || '--'
}

function strategyLabel(value) {
  return STRATEGY_LABELS[value] || value || '--'
}

function localIsoDate(date) {
  const year = date.getFullYear()
  const month = String(date.getMonth() + 1).padStart(2, '0')
  const day = String(date.getDate()).padStart(2, '0')
  return `${year}-${month}-${day}`
}

/**
 * 是否逾期。优先使用后端行级 overdue 标记；缺失时仅按 dueDate 做展示兜底。
 *
 * 兜底口径与后端一致：有截止日、早于今天，且尚未进入 DONE/VERIFIED/CLOSED。
 */
export function isPlanOverdue(plan, today = new Date()) {
  if (!plan) return false
  if (typeof plan.overdue === 'boolean') return plan.overdue
  const dueDate = typeof plan.dueDate === 'string' ? plan.dueDate.slice(0, 10) : ''
  if (!/^\d{4}-\d{2}-\d{2}$/.test(dueDate)) return false
  if (OVERDUE_EXEMPT.has(normalizeStatus(plan.status))) return false
  const now = today instanceof Date ? today : new Date(today)
  if (Number.isNaN(now.getTime())) return false
  return dueDate < localIsoDate(now)
}

function normalizeListResult(result) {
  return {
    items: Array.isArray(result?.items) ? result.items : [],
    total: Number(result?.total ?? 0) || 0,
    byStatus: result?.byStatus && typeof result.byStatus === 'object' ? result.byStatus : {},
    overdue: Number(result?.overdue ?? 0) || 0,
    matched: Number(result?.matched ?? 0) || 0,
  }
}

function projectOptionLabel(project) {
  return project?.name || project?.project_name || `项目 #${project?.id}`
}

function PlanFields({ form, setForm }) {
  const update = (key) => (event) => {
    const value = event.target.value
    setForm((prev) => ({ ...prev, [key]: value }))
  }

  return (
    <>
      <TextField
        fullWidth
        required
        size="small"
        margin="dense"
        label="标题"
        value={form.title}
        onChange={update('title')}
        inputProps={{ 'aria-label': 'remediation-title', maxLength: 500 }}
      />
      <FormControl fullWidth size="small" margin="dense">
        <InputLabel id="remediation-strategy-label">策略</InputLabel>
        <Select
          labelId="remediation-strategy-label"
          label="策略"
          value={form.strategy}
          onChange={update('strategy')}
          inputProps={{ 'aria-label': 'remediation-strategy' }}
        >
          {STRATEGIES.map((value) => (
            <MenuItem key={value} value={value}>
              {strategyLabel(value)}
            </MenuItem>
          ))}
        </Select>
      </FormControl>
      <TextField
        fullWidth
        size="small"
        margin="dense"
        label="负责人（可选）"
        value={form.owner}
        onChange={update('owner')}
        inputProps={{ 'aria-label': 'remediation-owner', maxLength: 120 }}
      />
      <TextField
        fullWidth
        size="small"
        margin="dense"
        type="date"
        label="截止日期（可选）"
        InputLabelProps={{ shrink: true }}
        value={form.dueDate}
        onChange={update('dueDate')}
        inputProps={{ 'aria-label': 'remediation-due-date' }}
      />
      <TextField
        fullWidth
        size="small"
        margin="dense"
        multiline
        minRows={3}
        label="整改措施（可选）"
        value={form.measures}
        onChange={update('measures')}
        inputProps={{ 'aria-label': 'remediation-measures', maxLength: 10000 }}
      />
    </>
  )
}

/**
 * 整改计划（P1-2）。
 *
 * 数据源是业务域 /api/remediation-plans（不是 AI 草稿域）。列表读取只要求登录与租户；
 * 新建/编辑/状态推进统一按 remediation:manage 权限显隐，加载中或无权限时隐藏入口
 * （fail-closed，避免点下去才 403）。
 */
export default function RemediationPlans() {
  const { has, loading: permissionsLoading } = usePermissions()
  const canManage = !permissionsLoading && has('remediation:manage')

  const [projects, setProjects] = useState([])
  const [filterProjectId, setFilterProjectId] = useState('')
  const [filterStatus, setFilterStatus] = useState('')
  const [onlyOverdue, setOnlyOverdue] = useState(false)
  const [result, setResult] = useState(EMPTY_RESULT)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [reloadToken, setReloadToken] = useState(0)

  const [createOpen, setCreateOpen] = useState(false)
  const [createForm, setCreateForm] = useState({
    projectId: '',
    title: '',
    strategy: 'MITIGATE',
    owner: '',
    dueDate: '',
    measures: '',
  })
  const [createError, setCreateError] = useState('')

  const [editPlan, setEditPlan] = useState(null)
  const [editForm, setEditForm] = useState({
    title: '',
    strategy: 'MITIGATE',
    owner: '',
    dueDate: '',
    measures: '',
  })
  const [editError, setEditError] = useState('')

  const [statusPlan, setStatusPlan] = useState(null)
  const [statusForm, setStatusForm] = useState({ status: '', verificationNote: '' })
  const [statusError, setStatusError] = useState('')
  const [busy, setBusy] = useState(false)

  const reload = () => setReloadToken((value) => value + 1)

  useEffect(() => {
    let active = true
    fetchProjects()
      .then((list) => {
        if (active) setProjects(Array.isArray(list) ? list : [])
      })
      .catch((err) => {
        // 项目名只用于展示映射；取不到不阻塞整改计划列表，但保留日志便于排查。
        console.warn('[RemediationPlans] 项目列表加载失败:', err)
      })
    return () => {
      active = false
    }
  }, [])

  useEffect(() => {
    let active = true
    setLoading(true)
    const params = {}
    if (filterProjectId) params.projectId = filterProjectId
    if (filterStatus) params.status = filterStatus
    if (onlyOverdue) params.overdue = true

    listRemediationPlans(params)
      .then((data) => {
        if (!active) return
        setResult(normalizeListResult(data))
        setError('')
      })
      .catch((err) => {
        if (!active) return
        setError(err.message || '整改计划加载失败')
        setResult(EMPTY_RESULT)
      })
      .finally(() => {
        if (active) setLoading(false)
      })
    return () => {
      active = false
    }
  }, [filterProjectId, filterStatus, onlyOverdue, reloadToken])

  const projectNameById = useMemo(() => {
    const map = {}
    for (const project of projects) {
      map[String(project.id)] = projectOptionLabel(project)
    }
    return map
  }, [projects])

  const projectLabel = (projectId) =>
    projectNameById[String(projectId)] || `项目 #${projectId}`

  const items = result.items
  const byStatus = result.byStatus || {}
  const overdueCount = result.overdue
  const statusCurrent = normalizeStatus(statusPlan?.status)
  const statusOptions = NEXT_STATUSES[statusCurrent] || []
  const needsVerificationNote = VERIFICATION_REQUIRED.has(statusForm.status)

  const openCreate = () => {
    const defaultProjectId =
      filterProjectId || (projects[0]?.id != null ? String(projects[0].id) : '')
    setCreateForm({
      projectId: defaultProjectId,
      title: '',
      strategy: 'MITIGATE',
      owner: '',
      dueDate: '',
      measures: '',
    })
    setCreateError('')
    setCreateOpen(true)
  }

  const handleCreate = async () => {
    const title = createForm.title.trim()
    if (!createForm.projectId || !title) return
    const payload = {
      projectId: Number(createForm.projectId),
      title,
      strategy: createForm.strategy,
    }
    if (createForm.owner.trim()) payload.owner = createForm.owner.trim()
    if (createForm.dueDate) payload.dueDate = createForm.dueDate
    if (createForm.measures.trim()) payload.measures = createForm.measures.trim()

    setBusy(true)
    setCreateError('')
    try {
      await createRemediationPlan(payload)
      setCreateOpen(false)
      reload()
    } catch (err) {
      setCreateError(err.message || '新建整改计划失败')
    } finally {
      setBusy(false)
    }
  }

  const openEdit = (plan) => {
    setEditPlan(plan)
    setEditForm({
      title: plan.title || '',
      strategy: plan.strategy || 'MITIGATE',
      owner: plan.owner || '',
      dueDate: plan.dueDate || '',
      measures: plan.measures || '',
    })
    setEditError('')
  }

  const handleEdit = async () => {
    if (!editPlan) return
    const title = editForm.title.trim()
    if (!title) return
    setBusy(true)
    setEditError('')
    try {
      await updateRemediationPlan(editPlan.id, {
        title,
        strategy: editForm.strategy,
        owner: editForm.owner.trim() || null,
        dueDate: editForm.dueDate || null,
        measures: editForm.measures.trim() || null,
      })
      setEditPlan(null)
      reload()
    } catch (err) {
      setEditError(err.message || '保存整改计划失败')
    } finally {
      setBusy(false)
    }
  }

  const openStatus = (plan) => {
    const current = normalizeStatus(plan.status)
    const allowed = NEXT_STATUSES[current] || []
    setStatusPlan(plan)
    setStatusForm({
      status: allowed[0] || '',
      verificationNote: plan.verificationNote || '',
    })
    setStatusError('')
  }

  const handleStatusChange = async () => {
    if (!statusPlan || !statusForm.status) return
    if (needsVerificationNote && !statusForm.verificationNote.trim()) return
    const payload = { status: statusForm.status }
    if (statusForm.verificationNote.trim()) {
      payload.verificationNote = statusForm.verificationNote.trim()
    }
    setBusy(true)
    setStatusError('')
    try {
      await changeRemediationPlanStatus(statusPlan.id, payload)
      setStatusPlan(null)
      reload()
    } catch (err) {
      // 400/409 的后端中文消息原样展示，不关闭弹窗，便于用户修正状态或说明后重试。
      setStatusError(err.message || '状态推进失败')
    } finally {
      setBusy(false)
    }
  }

  return (
    <Box>
      <Box
        sx={{
          display: 'flex',
          alignItems: 'flex-start',
          justifyContent: 'space-between',
          gap: 2,
          flexWrap: 'wrap',
          mb: 2,
        }}
      >
        <Box>
          <Typography variant="h5" sx={{ fontWeight: 600 }}>
            整改计划
          </Typography>
          <Typography variant="body2" sx={{ color: 'text.secondary', mt: 0.5 }}>
            跟踪风险处置的责任人、期限、措施与验证闭环；关闭通过状态推进到「已关闭」完成，不提供删除。
          </Typography>
        </Box>
        {canManage ? (
          <Button variant="contained" onClick={openCreate} sx={{ textTransform: 'none' }}>
            新建整改计划
          </Button>
        ) : null}
      </Box>

      {!permissionsLoading && !canManage ? (
        <Alert severity="info" sx={{ mb: 2 }}>
          当前账号没有 remediation:manage 权限，仅可查看整改计划。
        </Alert>
      ) : null}

      {error ? (
        <Alert severity="error" sx={{ mb: 2 }} onClose={() => setError('')}>
          {error}
        </Alert>
      ) : null}

      <Box sx={{ display: 'flex', gap: 2, alignItems: 'center', flexWrap: 'wrap', mb: 2 }}>
        <FormControl size="small" sx={{ minWidth: 180 }}>
          <InputLabel id="remediation-filter-project-label">项目</InputLabel>
          <Select
            labelId="remediation-filter-project-label"
            label="项目"
            value={filterProjectId}
            onChange={(event) => setFilterProjectId(event.target.value)}
            inputProps={{ 'aria-label': 'remediation-filter-project' }}
          >
            <MenuItem value="">全部项目</MenuItem>
            {projects.map((project) => (
              <MenuItem key={project.id} value={String(project.id)}>
                {projectOptionLabel(project)}
              </MenuItem>
            ))}
          </Select>
        </FormControl>
        <FormControl size="small" sx={{ minWidth: 150 }}>
          <InputLabel id="remediation-filter-status-label">状态</InputLabel>
          <Select
            labelId="remediation-filter-status-label"
            label="状态"
            value={filterStatus}
            onChange={(event) => setFilterStatus(event.target.value)}
            inputProps={{ 'aria-label': 'remediation-filter-status' }}
          >
            <MenuItem value="">全部状态</MenuItem>
            {STATUS_ORDER.map((status) => (
              <MenuItem key={status} value={status}>
                {STATUS_LABELS[status]}
              </MenuItem>
            ))}
          </Select>
        </FormControl>
        <FormControlLabel
          control={
            <Checkbox
              checked={onlyOverdue}
              onChange={(event) => setOnlyOverdue(event.target.checked)}
              inputProps={{ 'aria-label': '仅看逾期' }}
            />
          }
          label="仅看逾期"
        />
      </Box>

      <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap', mb: 2 }}>
        {STATUS_ORDER.map((status) => (
          <Chip
            key={status}
            size="small"
            variant="outlined"
            data-testid={`remediation-summary-${status}`}
            label={`${STATUS_LABELS[status]} ${Number(byStatus[status] ?? 0) || 0}`}
          />
        ))}
        {byStatus.UNKNOWN ? (
          <Chip
            size="small"
            variant="outlined"
            data-testid="remediation-summary-UNKNOWN"
            label={`未知 ${Number(byStatus.UNKNOWN) || 0}`}
          />
        ) : null}
        <Chip
          size="small"
          color={overdueCount > 0 ? 'error' : 'default'}
          variant={overdueCount > 0 ? 'filled' : 'outlined'}
          data-testid="remediation-summary-overdue"
          label={`已逾期 ${overdueCount}`}
        />
      </Box>

      <TableContainer component={Paper} sx={{ borderRadius: 2 }}>
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell>标题</TableCell>
              <TableCell>项目</TableCell>
              <TableCell>策略</TableCell>
              <TableCell>负责人</TableCell>
              <TableCell>截止日期</TableCell>
              <TableCell>状态</TableCell>
              <TableCell>措施</TableCell>
              <TableCell align="right">操作</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {loading ? (
              <TableRow>
                <TableCell colSpan={8} align="center" sx={{ py: 4 }}>
                  <CircularProgress size={22} />
                </TableCell>
              </TableRow>
            ) : items.length === 0 ? (
              <TableRow>
                <TableCell colSpan={8} align="center" sx={{ py: 4, color: 'text.secondary' }}>
                  暂无整改计划
                </TableCell>
              </TableRow>
            ) : (
              items.map((plan) => {
                const status = normalizeStatus(plan.status)
                const overdue = isPlanOverdue(plan)
                const canAct = canManage && status !== 'CLOSED'
                return (
                  <TableRow
                    key={plan.id}
                    hover
                    data-testid={`remediation-plan-row-${plan.id}`}
                    sx={overdue ? { bgcolor: 'rgba(211, 47, 47, 0.06)' } : undefined}
                  >
                    <TableCell sx={{ maxWidth: 260 }}>
                      <Typography variant="body2" noWrap title={plan.title || ''}>
                        {plan.title || '（无标题）'}
                      </Typography>
                    </TableCell>
                    <TableCell>{projectLabel(plan.projectId)}</TableCell>
                    <TableCell>{strategyLabel(plan.strategy)}</TableCell>
                    <TableCell>{plan.owner || '--'}</TableCell>
                    <TableCell>{plan.dueDate || '--'}</TableCell>
                    <TableCell>
                      <Box sx={{ display: 'flex', gap: 0.5, flexWrap: 'wrap' }}>
                        <Chip
                          size="small"
                          label={statusLabel(plan.status)}
                          color={STATUS_COLORS[status] || 'default'}
                          sx={{ fontWeight: 600 }}
                        />
                        {overdue ? (
                          <Chip size="small" color="error" label="已逾期" sx={{ fontWeight: 600 }} />
                        ) : null}
                      </Box>
                    </TableCell>
                    <TableCell sx={{ maxWidth: 280 }}>
                      <Typography variant="body2" noWrap title={plan.measures || ''}>
                        {plan.measures || '--'}
                      </Typography>
                    </TableCell>
                    <TableCell align="right">
                      {canAct ? (
                        <Box sx={{ display: 'flex', justifyContent: 'flex-end', gap: 1 }}>
                          <Button size="small" onClick={() => openEdit(plan)} sx={{ textTransform: 'none' }}>
                            编辑
                          </Button>
                          <Button
                            size="small"
                            onClick={() => openStatus(plan)}
                            sx={{ textTransform: 'none' }}
                          >
                            推进状态
                          </Button>
                        </Box>
                      ) : null}
                    </TableCell>
                  </TableRow>
                )
              })
            )}
          </TableBody>
        </Table>
      </TableContainer>

      <Dialog
        open={createOpen}
        onClose={() => { if (!busy) setCreateOpen(false) }}
        fullWidth
        maxWidth="sm"
      >
        <DialogTitle>新建整改计划</DialogTitle>
        <DialogContent dividers>
          {createError ? (
            <Alert severity="error" sx={{ mb: 2 }} onClose={() => setCreateError('')}>
              {createError}
            </Alert>
          ) : null}
          <FormControl fullWidth size="small" margin="dense">
            <InputLabel id="remediation-project-label">项目</InputLabel>
            <Select
              labelId="remediation-project-label"
              label="项目"
              value={createForm.projectId}
              onChange={(event) =>
                setCreateForm((prev) => ({ ...prev, projectId: event.target.value }))
              }
              inputProps={{ 'aria-label': 'remediation-project' }}
            >
              <MenuItem value="" disabled>
                请选择项目
              </MenuItem>
              {projects.map((project) => (
                <MenuItem key={project.id} value={String(project.id)}>
                  {projectOptionLabel(project)}
                </MenuItem>
              ))}
            </Select>
          </FormControl>
          <PlanFields form={createForm} setForm={setCreateForm} />
          <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block', mt: 1 }}>
            关联风险发现/资产为可选项，本页暂不选择，可由接口补充。
          </Typography>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setCreateOpen(false)} disabled={busy} sx={{ textTransform: 'none' }}>
            取消
          </Button>
          <Button
            variant="contained"
            onClick={handleCreate}
            disabled={busy || !createForm.projectId || !createForm.title.trim()}
            sx={{ textTransform: 'none' }}
          >
            {busy ? '提交中...' : '创建'}
          </Button>
        </DialogActions>
      </Dialog>

      <Dialog
        open={Boolean(editPlan)}
        onClose={() => { if (!busy) setEditPlan(null) }}
        fullWidth
        maxWidth="sm"
      >
        <DialogTitle>编辑整改计划</DialogTitle>
        <DialogContent dividers>
          {editError ? (
            <Alert severity="error" sx={{ mb: 2 }} onClose={() => setEditError('')}>
              {editError}
            </Alert>
          ) : null}
          {editPlan ? (
            <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block', mb: 1 }}>
              项目：{projectLabel(editPlan.projectId)}（归属与状态不可在本弹窗修改）
            </Typography>
          ) : null}
          <PlanFields form={editForm} setForm={setEditForm} />
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setEditPlan(null)} disabled={busy} sx={{ textTransform: 'none' }}>
            取消
          </Button>
          <Button
            variant="contained"
            onClick={handleEdit}
            disabled={busy || !editForm.title.trim()}
            sx={{ textTransform: 'none' }}
          >
            {busy ? '保存中...' : '保存'}
          </Button>
        </DialogActions>
      </Dialog>

      <Dialog
        open={Boolean(statusPlan)}
        onClose={() => { if (!busy) setStatusPlan(null) }}
        fullWidth
        maxWidth="sm"
      >
        <DialogTitle>
          推进状态{statusPlan?.title ? `：${statusPlan.title}` : ''}
        </DialogTitle>
        <DialogContent dividers>
          {statusError ? (
            <Alert severity="error" sx={{ mb: 2 }} onClose={() => setStatusError('')}>
              {statusError}
            </Alert>
          ) : null}
          {statusPlan ? (
            <Box sx={{ pt: 1 }}>
              <Typography variant="body2" sx={{ mb: 1 }}>
                当前状态：{statusLabel(statusPlan.status)}
              </Typography>
              <FormControl fullWidth size="small" margin="dense">
                <InputLabel id="remediation-status-target-label">目标状态</InputLabel>
                <Select
                  labelId="remediation-status-target-label"
                  label="目标状态"
                  value={statusForm.status}
                  onChange={(event) =>
                    setStatusForm((prev) => ({ ...prev, status: event.target.value }))
                  }
                  inputProps={{ 'aria-label': 'remediation-status-target' }}
                >
                  {statusOptions.map((status) => (
                    <MenuItem key={status} value={status}>
                      {STATUS_LABELS[status]}
                    </MenuItem>
                  ))}
                </Select>
              </FormControl>
              <TextField
                fullWidth
                multiline
                minRows={3}
                size="small"
                margin="dense"
                label="验证说明"
                value={statusForm.verificationNote}
                onChange={(event) =>
                  setStatusForm((prev) => ({ ...prev, verificationNote: event.target.value }))
                }
                inputProps={{ 'aria-label': 'remediation-verification-note', maxLength: 10000 }}
              />
              {needsVerificationNote ? (
                <Typography variant="caption" color="error" sx={{ display: 'block', mt: 0.5 }}>
                  进入「{statusLabel(statusForm.status)}」前必须填写验证说明
                </Typography>
              ) : null}
            </Box>
          ) : null}
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setStatusPlan(null)} disabled={busy} sx={{ textTransform: 'none' }}>
            取消
          </Button>
          <Button
            variant="contained"
            onClick={handleStatusChange}
            disabled={
              busy ||
              !statusForm.status ||
              (needsVerificationNote && !statusForm.verificationNote.trim())
            }
            sx={{ textTransform: 'none' }}
          >
            {busy ? '提交中...' : '确认推进'}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  )
}
