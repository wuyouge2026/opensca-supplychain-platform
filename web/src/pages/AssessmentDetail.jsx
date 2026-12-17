import React, { useCallback, useEffect, useState } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import Alert from '@mui/material/Alert'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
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
import Select from '@mui/material/Select'
import Stack from '@mui/material/Stack'
import TextField from '@mui/material/TextField'
import Tooltip from '@mui/material/Tooltip'
import Typography from '@mui/material/Typography'
import {
  autofillChecklistAssessment,
  bindChecklistScan,
  deleteChecklistAssessment,
  fetchChecklistAssessment,
  fetchScanTasks,
} from '../api/client'
import { usePermissions } from '../hooks/usePermissions'
import ChecklistFillTab from './ChecklistFillTab'
import ChecklistReportTab from './ChecklistReportTab'

/**
 * 项目扫描任务的候选集：同项目 + 已完成。
 *
 * 为什么在前端过滤：`GET /scans` 只支持分页，没有 projectId/status 参数（后端 ScanController
 * 只接收 limit/offset）。绑定接口本身会校验"扫描任务必须属于该作业的项目"，所以这里
 * 少给一条候选最多是多一次 404，**不会**让别的项目的扫描被绑上。
 *
 * @param tasks `GET /scans` 返回的任务数组
 * @param projectId 作业所属项目；客户级作业为 null（没有可绑的项目扫描）
 * @returns 可绑定的扫描任务
 */
export function completedProjectScans(tasks, projectId) {
  if (!projectId) return []
  return (Array.isArray(tasks) ? tasks : []).filter(
    (task) => task && task.status === 'COMPLETED' && Number(task.projectId) === Number(projectId),
  )
}

/**
 * 作业详情（第一步：作业头与绑定扫描 + 自动回填）。
 *
 * 逐条填写 Tab 与合成/报告页签是后两步，本页先给出"这个作业是什么、绑了哪次扫描、
 * 机器判定跑出来什么"——这三件事决定了后面两步能不能用。
 */
export default function AssessmentDetail() {
  const { assessmentId } = useParams()
  const navigate = useNavigate()
  // 绑定扫描 / 自动回填都挂 checklist:manage（后端同码）：没权限不渲染入口，而不是点了 403
  const { has } = usePermissions()
  const canManageChecklist = has('checklist:manage')
  const [assessment, setAssessment] = useState(null)
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const [autofill, setAutofill] = useState(null)
  const [scanCandidates, setScanCandidates] = useState([])
  const [scansLoading, setScansLoading] = useState(false)
  const [selectedScanId, setSelectedScanId] = useState('')
  const [bindPrimary, setBindPrimary] = useState(true)
  const [notice, setNotice] = useState('')
  // 删除（2026-12-17）：与作业中心同一状态门（仅 DRAFT），成功后回列表
  const [deleteOpen, setDeleteOpen] = useState(false)
  const [deleteName, setDeleteName] = useState('')
  const [deleting, setDeleting] = useState(false)
  const [deleteError, setDeleteError] = useState('')
  // 客户级作业的 project_id 为 NULL（后端 scope='CUSTOMER'）：没有项目就没有项目扫描可选。
  // 作业详情接口不返回 scope，projectId 为空是页面上唯一可靠的判据。
  const projectId = assessment?.projectId ?? null

  const load = useCallback(async () => {
    setLoading(true)
    setError('')
    try {
      setAssessment(await fetchChecklistAssessment(assessmentId))
    } catch (err) {
      setError(err?.response?.data?.message || err?.message || '加载作业失败')
    } finally {
      setLoading(false)
    }
  }, [assessmentId])

  useEffect(() => {
    load()
  }, [load])

  // 候选扫描：只在项目级作业上取。客户级作业没有项目，发请求也只会拿到一堆无关任务。
  useEffect(() => {
    if (!projectId) {
      setScanCandidates([])
      return undefined
    }
    let alive = true
    setScansLoading(true)
    fetchScanTasks()
      .then((tasks) => {
        if (alive) setScanCandidates(completedProjectScans(tasks, projectId))
      })
      .catch(() => {
        // 列表拉不到不该把作业详情页拖垮：绑定入口保留为"无候选"并给出提示
        if (alive) setScanCandidates([])
      })
      .finally(() => {
        if (alive) setScansLoading(false)
      })
    return () => { alive = false }
  }, [projectId])

  const doAutofill = useCallback(async () => {
    setBusy('autofill')
    setError('')
    try {
      setAutofill(await autofillChecklistAssessment(assessmentId))
      await load()
    } catch (err) {
      setError(err?.response?.data?.message || err?.message || '自动回填失败')
    } finally {
      setBusy('')
    }
  }, [assessmentId, load])

  const doBind = useCallback(async () => {
    if (!selectedScanId) return
    setBusy('bind')
    setError('')
    setNotice('')
    try {
      const scanTaskId = Number(selectedScanId)
      await bindChecklistScan(assessmentId, scanTaskId, bindPrimary)
      setNotice(`已绑定扫描任务 #${scanTaskId}${bindPrimary ? '（主扫描）' : ''}；重算快照后才能生成报告`)
      setSelectedScanId('')
      await load()
    } catch (err) {
      setError(err?.response?.data?.message || err?.message || '绑定扫描任务失败')
    } finally {
      setBusy('')
    }
  }, [assessmentId, bindPrimary, load, selectedScanId])

  // 后端未给出模板版本号时退回裸版本 ID（不编造）；版本号才能真正让人对上是哪版检查表
  const versionLabel = assessment?.templateVersionNo
    ? `v${assessment.templateVersionNo}`
    : `#${assessment?.templateVersionId ?? '—'}`

  const isDraft = (assessment?.status || '').toUpperCase() === 'DRAFT'
  const canDelete = canManageChecklist && isDraft
  const deleteDisabledReason = !isDraft
    ? '已提交/已评审/已锁定的作业不可删除；请先重开为 DRAFT'
    : '删除草稿作业（应答/证据/合成快照一并清理；已生成的报告保留）'

  const openDelete = useCallback(() => {
    setDeleteName('')
    setDeleteError('')
    setDeleteOpen(true)
  }, [])

  const confirmDelete = useCallback(async () => {
    setDeleting(true)
    setDeleteError('')
    try {
      const result = await deleteChecklistAssessment(assessmentId)
      setDeleteOpen(false)
      navigate('/checklist/assessments', {
        state: {
          notice:
            `作业「${assessment?.name || `#${assessmentId}`}」已删除（应答 `
            + `${result?.responsesCount ?? 0} 条、证据 ${result?.evidenceCount ?? 0} 条已清理；`
            + '已生成的报告保留在报告中心）',
        },
      })
    } catch (err) {
      setDeleteError(err?.response?.data?.message || err?.message || '删除失败')
    } finally {
      setDeleting(false)
    }
  }, [assessment, assessmentId, navigate])

  return (
    <Box>
      <Button size="small" onClick={() => navigate('/checklist/assessments')} sx={{ mb: 1 }}>
        ← 返回作业列表
      </Button>

      <Box sx={{ display: 'flex', justifyContent: 'flex-end', mb: 1 }}>
        {canManageChecklist ? (
          <Tooltip describeChild title={deleteDisabledReason}>
            {canDelete ? (
              <Button size="small" color="error" data-testid="assessment-delete-detail" onClick={openDelete}>
                删除作业
              </Button>
            ) : (
              <span>
                <Button size="small" color="error" disabled data-testid="assessment-delete-detail">
                  删除作业
                </Button>
              </span>
            )}
          </Tooltip>
        ) : null}
      </Box>

      {error ? (
        <Alert severity="error" sx={{ mb: 2 }} onClose={() => setError('')}>
          {error}
        </Alert>
      ) : null}

      {notice ? (
        <Alert severity="success" sx={{ mb: 2 }} onClose={() => setNotice('')}>
          {notice}
        </Alert>
      ) : null}

      <Card sx={{ borderRadius: 2, mb: 2 }}>
        <CardContent>
          {loading ? (
            <CircularProgress size={20} />
          ) : (
            <>
              <Typography variant="h6" sx={{ fontWeight: 700, mb: 0.5 }}>
                {assessment?.name || `作业 #${assessmentId}`}
              </Typography>
              <Stack direction="row" spacing={1} flexWrap="wrap">
                <Chip size="small" label={`作业 #${assessment?.assessmentId}`} />
                <Chip size="small" label={assessment?.projectId ? `项目 #${assessment.projectId}` : '客户级作业'} />
                <Chip size="small" label={`模板版本 ${versionLabel}`} />
                <Chip size="small" variant="outlined" label={assessment?.status} />
                <Chip size="small" label={`被评估方 ${assessment?.assessorOrg || '—'}`} />
              </Stack>
            </>
          )}
        </CardContent>
      </Card>

      <Card sx={{ borderRadius: 2, mb: 2 }}>
        <CardContent>
          <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 1 }}>
            绑定的扫描任务（技术事实基准）
          </Typography>
          {assessment?.scans?.length ? (
            <Stack direction="row" spacing={1} flexWrap="wrap">
              {assessment.scans.map((scan) => (
                <Chip
                  key={scan.scanTaskId}
                  label={`#${scan.scanTaskId} · ${scan.status}${scan.isPrimary ? ' · 主扫描' : ''}`}
                  color={scan.isPrimary ? 'primary' : 'default'}
                  variant={scan.isPrimary ? 'filled' : 'outlined'}
                />
              ))}
            </Stack>
          ) : (
            <Alert severity="warning">
              还没有绑定扫描任务——没有技术事实，自动回填与"结合技术检测"就不会成立。
            </Alert>
          )}

          <Box sx={{ mt: 2 }}>
            <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1 }}>
              关联扫描任务
            </Typography>
            {projectId && canManageChecklist ? (
              <>
                <Stack direction="row" spacing={1.5} alignItems="center" flexWrap="wrap">
                  <FormControl size="small" sx={{ minWidth: 260 }} disabled={scansLoading || scanCandidates.length === 0}>
                    <InputLabel id="assessment-bind-scan-label">选择本项目已完成扫描</InputLabel>
                    <Select
                      labelId="assessment-bind-scan-label"
                      label="选择本项目已完成扫描"
                      value={selectedScanId}
                      onChange={(event) => setSelectedScanId(event.target.value)}
                    >
                      {scanCandidates.map((task) => (
                        <MenuItem key={task.id} value={String(task.id)}>
                          {`#${task.id} · ${task.projectName || `项目 #${task.projectId}`}`}
                        </MenuItem>
                      ))}
                    </Select>
                  </FormControl>
                  <FormControlLabel
                    control={
                      <Checkbox
                        checked={bindPrimary}
                        onChange={(event) => setBindPrimary(event.target.checked)}
                      />
                    }
                    label="设为主扫描"
                  />
                  <Button
                    variant="contained"
                    size="small"
                    onClick={doBind}
                    disabled={!selectedScanId || busy === 'bind'}
                  >
                    {busy === 'bind' ? <CircularProgress size={18} /> : '绑定'}
                  </Button>
                </Stack>
                {!scansLoading && scanCandidates.length === 0 ? (
                  <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 1 }}>
                    该项目还没有已完成的扫描任务——先完成一次扫描，再回来绑定作为技术事实基准。
                  </Typography>
                ) : null}
              </>
            ) : (
              <Alert severity="info">
                客户级作业暂无关联项目扫描；请改用项目级作业，或先绑定客户下的项目。
              </Alert>
            )}
          </Box>
        </CardContent>
      </Card>

      <Card sx={{ borderRadius: 2 }}>
        <CardContent>
          <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 1 }}>
            自动回填（结合技术检测）
          </Typography>
          <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap">
            <Button
              variant="contained"
              disabled={busy === 'autofill' || !canManageChecklist}
              onClick={doAutofill}
            >
              {busy === 'autofill' ? <CircularProgress size={18} /> : '执行自动回填'}
            </Button>
            <Typography variant="body2" color="text.secondary">
              只写机器判定与生效值，**不动人工判定**；无数据不预填。
            </Typography>
            {!canManageChecklist ? (
              <Typography variant="caption" color="text.secondary">
                当前账号没有「检查表管理」权限（checklist:manage），绑定/回填请联系管理员授予。
              </Typography>
            ) : null}
          </Stack>

          {autofill ? (
            <Box sx={{ mt: 1.5 }}>
              <Stack direction="row" spacing={1} flexWrap="wrap">
                <Chip color="primary" label={`预填 ${autofill.filled} 条`} />
                <Chip label={`跳过 ${autofill.skippedCount} 条`} />
                {autofill.effectiveChanges ? (
                  <Chip color="warning" label={`生效值变化 ${autofill.effectiveChanges} 条`} />
                ) : null}
                <Chip variant="outlined" label={autofill.autoRulesStatus || '绑定表状态未知'} />
              </Stack>
              {autofill.skippedSample?.length ? (
                <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 1 }}>
                  跳过示例：
                  {autofill.skippedSample
                    .map((row) => `${row.itemNo}（${row.reason}）`)
                    .join('；')}
                </Typography>
              ) : null}
            </Box>
          ) : null}

          <Alert severity="info" sx={{ mt: 2 }}>
            还剩：<strong>合成与报告页签</strong>（重算快照、材料缺口、生成/下载报告）。
          </Alert>
        </CardContent>
      </Card>

      <ChecklistFillTab assessmentId={assessmentId} onChanged={load} canManage={canManageChecklist} />

      <ChecklistReportTab assessmentId={assessmentId}
                           canGenerate={Boolean(assessment?.scans?.length)}
                           canManage={canManageChecklist} />

      {/* 删除确认：输入作业名防误删；成功后回列表（报告保留在报告中心） */}
      <Dialog open={deleteOpen} onClose={() => !deleting && setDeleteOpen(false)} maxWidth="xs" fullWidth>
        <DialogTitle sx={{ fontWeight: 600 }}>删除评估作业</DialogTitle>
        <DialogContent>
          {deleteError && <Alert severity="error" sx={{ mb: 2 }}>{deleteError}</Alert>}
          <Typography variant="body2">
            确认删除作业 <b>{assessment?.name || `#${assessmentId}`}</b>？
            其应答、证据附件、绑定扫描与合成快照会一并清理。
          </Typography>
          <Typography variant="caption" sx={{ display: 'block', mt: 1, color: 'text.secondary' }}>
            已生成的报告不受影响，仍可在报告中心下载。此操作不可撤销。
          </Typography>
          <TextField
            fullWidth
            size="small"
            margin="dense"
            label="请输入作业名以确认删除"
            aria-label="请输入作业名以确认删除"
            value={deleteName}
            onChange={(event) => setDeleteName(event.target.value)}
          />
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          <Button onClick={() => setDeleteOpen(false)} disabled={deleting}>取消</Button>
          <Button
            variant="contained"
            color="error"
            disabled={deleting || !assessment || deleteName !== (assessment?.name || '')}
            data-testid="assessment-delete-confirm"
            onClick={confirmDelete}
          >
            {deleting ? <CircularProgress size={18} /> : '确认删除'}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  )
}