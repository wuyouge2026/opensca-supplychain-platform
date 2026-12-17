import React, { useCallback, useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import Alert from '@mui/material/Alert'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Chip from '@mui/material/Chip'
import CircularProgress from '@mui/material/CircularProgress'
import Dialog from '@mui/material/Dialog'
import DialogActions from '@mui/material/DialogActions'
import DialogContent from '@mui/material/DialogContent'
import DialogTitle from '@mui/material/DialogTitle'
import FormControl from '@mui/material/FormControl'
import Grid from '@mui/material/Grid'
import InputLabel from '@mui/material/InputLabel'
import LinearProgress from '@mui/material/LinearProgress'
import MenuItem from '@mui/material/MenuItem'
import Select from '@mui/material/Select'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import TextField from '@mui/material/TextField'
import Typography from '@mui/material/Typography'
import {
  createChecklistAssessment,
  fetchChecklistAssessments,
  fetchChecklistTemplates,
  fetchProjects,
} from '../api/client'
import { usePermissions } from '../hooks/usePermissions'

/** 作业状态 → 展示色（与后端 checklist_assessment.status 对齐）。 */
const STATUS_COLORS = {
  DRAFT: 'default',
  IN_PROGRESS: 'info',
  SUBMITTED: 'primary',
  REVIEWED: 'secondary',
  LOCKED: 'success',
}

/**
 * 检查表评估作业中心：作业列表 + 建作业。
 *
 * 建作业有两个前置条件（后端强制，页面提前提示）：项目属于当前租户、模板版本已发布。
 * 「版本 ID」目前要手填——后端还没有"列出版本"的接口（`GET /checklist/templates/{id}/versions`
 * 待补），发布版本时页面会给出 ID。
 *
 * 权限口径（2026-12-17 审计 P1）：建作业端点挂 checklist:manage，没有该权限的账号
 * 不渲染「新建作业」入口——此前按钮可见可点、点了 403（fail-closed 原则：宁可少显示）。
 * 列表读取不受权限约束（后端 GET 对登录用户开放）。
 */
export default function AssessmentCenter() {
  const navigate = useNavigate()
  const { has, loading: permissionsLoading } = usePermissions()
  const canManageChecklist = has('checklist:manage')
  const [rows, setRows] = useState([])
  const [projects, setProjects] = useState([])
  const [templates, setTemplates] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [projectFilter, setProjectFilter] = useState('')
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const [form, setForm] = useState({
    projectId: '',
    templateVersionId: '',
    name: '',
    assessorOrg: '',
  })

  const load = useCallback(async () => {
    setLoading(true)
    setError('')
    try {
      setRows(await fetchChecklistAssessments(projectFilter || undefined))
    } catch (err) {
      setError(err?.response?.data?.message || err?.message || '加载作业失败')
    } finally {
      setLoading(false)
    }
  }, [projectFilter])

  useEffect(() => {
    load()
  }, [load])

  useEffect(() => {
    fetchProjects()
      .then((data) => setProjects(Array.isArray(data) ? data : []))
      .catch(() => setProjects([]))
    // 已发布的模板版本：建作业只能选 RELEASED（后端也强制），提前列出来省得手填版本 ID
    fetchChecklistTemplates()
      .then((data) => setTemplates(Array.isArray(data) ? data : []))
      .catch(() => setTemplates([]))
  }, [])

  /** 下拉可选项：只列已发布版本（建作业的前置条件，后端也会强制校验） */
  const releasedVersions = useMemo(
    () =>
      templates
        .filter((item) => item.latestVersion?.status === 'RELEASED')
        .map((item) => ({
          versionId: item.latestVersion.versionId,
          label: `${item.name} · v${item.latestVersion.versionNo}（${item.latestVersion.itemCount} 条）`,
        })),
    [templates],
  )

  const summary = useMemo(() => {
    const total = rows.length
    const conflicts = rows.reduce((sum, row) => sum + (row.conflictCount || 0), 0)
    const assessed = rows.reduce((sum, row) => sum + (row.progress?.assessed || 0), 0)
    const items = rows.reduce((sum, row) => sum + (row.progress?.total || 0), 0)
    return { total, conflicts, assessed, items }
  }, [rows])

  const submit = useCallback(async () => {
    if (!form.projectId || !form.templateVersionId || !form.name) {
      setError('项目、模板版本 ID、作业名都不能空')
      return
    }
    setBusy(true)
    setError('')
    try {
      const created = await createChecklistAssessment({
        projectId: Number(form.projectId),
        templateVersionId: Number(form.templateVersionId),
        name: form.name,
        assessorOrg: form.assessorOrg,
      })
      setOpen(false)
      setForm({ projectId: '', templateVersionId: '', name: '', assessorOrg: '' })
      await load()
      if (created?.assessmentId) {
        navigate(`/checklist/assessments/${created.assessmentId}`)
      }
    } catch (err) {
      // 版本未发布 / 项目越权 / 版本不存在，后端都给可读原因
      setError(err?.response?.data?.message || err?.message || '建作业失败')
    } finally {
      setBusy(false)
    }
  }, [form, load, navigate])

  return (
    <Box>
      <Box sx={{ display: 'flex', alignItems: 'center', mb: 2, gap: 2 }}>
        <Box sx={{ flexGrow: 1 }}>
          <Typography variant="h5" sx={{ fontWeight: 700 }}>
            检查表评估作业
          </Typography>
          <Typography variant="body2" color="text.secondary">
            作业 = 一个项目 + 一个已发布的检查表版本 + 若干扫描任务；填写与报告都在作业详情里。
          </Typography>
        </Box>
        <FormControl size="small" sx={{ minWidth: 180 }}>
          <InputLabel id="project-filter-label">项目</InputLabel>
          <Select
            labelId="project-filter-label"
            label="项目"
            value={projectFilter}
            onChange={(event) => setProjectFilter(event.target.value)}
          >
            <MenuItem value="">全部项目</MenuItem>
            {projects.map((project) => (
              <MenuItem key={project.id} value={project.id}>
                {project.name}
              </MenuItem>
            ))}
          </Select>
        </FormControl>
        {permissionsLoading ? null : canManageChecklist ? (
          <Button variant="contained" onClick={() => setOpen(true)}>
            新建作业
          </Button>
        ) : (
          <Typography variant="caption" color="text.secondary">
            当前账号没有「检查表管理」权限（checklist:manage），新建作业请联系管理员授予。
          </Typography>
        )}
      </Box>

      {error ? (
        <Alert severity="error" sx={{ mb: 2 }} onClose={() => setError('')}>
          {error}
        </Alert>
      ) : null}

      <Card sx={{ borderRadius: 2 }}>
        <CardContent sx={{ pb: 1 }}>
          <Typography variant="body2" color="text.secondary">
            {summary.total} 个作业 · 已判定 {summary.assessed}/{summary.items} 项 · 冲突{' '}
            {summary.conflicts} 处
          </Typography>
        </CardContent>
        {loading ? <LinearProgress /> : null}
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>作业</TableCell>
                <TableCell>项目</TableCell>
                <TableCell>被评估方</TableCell>
                <TableCell>模板版本</TableCell>
                <TableCell sx={{ minWidth: 160 }}>进度</TableCell>
                <TableCell align="right">冲突</TableCell>
                <TableCell>状态</TableCell>
                <TableCell align="right">操作</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {rows.map((row) => {
                const assessed = row.progress?.assessed || 0
                const total = row.progress?.total || 0
                const percent = total ? Math.round((assessed / total) * 100) : 0
                // 仅当后端给出模板版本号时显示 vN；缺失则退回裸版本 ID（不编造版本号）
                const versionLabel = row.templateVersionNo
                  ? `v${row.templateVersionNo}`
                  : `#${row.templateVersionId}`
                return (
                  <TableRow key={row.assessmentId} hover>
                    <TableCell>
                      <Typography variant="body2" sx={{ fontWeight: 600 }}>
                        {row.name}
                      </Typography>
                      <Typography variant="caption" color="text.secondary">
                        #{row.assessmentId}
                      </Typography>
                    </TableCell>
                    <TableCell>{row.projectName}</TableCell>
                    <TableCell>{row.assessorOrg || '—'}</TableCell>
                    <TableCell>{versionLabel}</TableCell>
                    <TableCell>
                      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                        <LinearProgress
                          variant="determinate"
                          value={percent}
                          sx={{ flexGrow: 1, height: 6, borderRadius: 3 }}
                        />
                        <Typography variant="caption" sx={{ whiteSpace: 'nowrap' }}>
                          {assessed}/{total}
                        </Typography>
                      </Box>
                    </TableCell>
                    <TableCell align="right">
                      {row.conflictCount ? (
                        <Chip size="small" color="warning" label={row.conflictCount} />
                      ) : (
                        '0'
                      )}
                    </TableCell>
                    <TableCell>
                      <Chip
                        size="small"
                        variant="outlined"
                        color={STATUS_COLORS[row.status] || 'default'}
                        label={row.status}
                      />
                    </TableCell>
                    <TableCell align="right">
                      <Button
                        size="small"
                        onClick={() => navigate(`/checklist/assessments/${row.assessmentId}`)}
                      >
                        填写与报告
                      </Button>
                    </TableCell>
                  </TableRow>
                )
              })}
              {!rows.length && !loading ? (
                <TableRow>
                  <TableCell colSpan={8}>
                    <Typography variant="body2" color="text.secondary">
                      还没有作业。先到「检查表评估」页导入并发布一个检查表版本，再回来新建作业。
                    </Typography>
                  </TableCell>
                </TableRow>
              ) : null}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>

      <Dialog open={open} onClose={() => setOpen(false)} maxWidth="sm" fullWidth>
        <DialogTitle>新建评估作业</DialogTitle>
        <DialogContent>
          <Grid container spacing={2} sx={{ mt: 0.5 }}>
            <Grid item xs={12}>
              <FormControl fullWidth size="small">
                <InputLabel id="create-project-label">项目 *</InputLabel>
                <Select
                  labelId="create-project-label"
                  label="项目 *"
                  value={form.projectId}
                  onChange={(event) => setForm({ ...form, projectId: event.target.value })}
                >
                  {projects.map((project) => (
                    <MenuItem key={project.id} value={project.id}>
                      {project.name}
                    </MenuItem>
                  ))}
                </Select>
              </FormControl>
            </Grid>
            <Grid item xs={12}>
              {releasedVersions.length ? (
                <FormControl fullWidth size="small">
                  <InputLabel id="create-version-label">模板版本 *</InputLabel>
                  <Select
                    labelId="create-version-label"
                    label="模板版本 *"
                    value={form.templateVersionId}
                    onChange={(event) =>
                      setForm({ ...form, templateVersionId: event.target.value })
                    }
                  >
                    {releasedVersions.map((option) => (
                      <MenuItem key={option.versionId} value={option.versionId}>
                        {option.label}
                      </MenuItem>
                    ))}
                  </Select>
                </FormControl>
              ) : (
                <TextField
                  fullWidth
                  size="small"
                  type="number"
                  label="模板版本 ID *"
                  helperText="列表里没有已发布版本：先去检查表评估页发布一个版本"
                  value={form.templateVersionId}
                  onChange={(event) =>
                    setForm({ ...form, templateVersionId: event.target.value })
                  }
                />
              )}
            </Grid>
            <Grid item xs={12}>
              <TextField
                fullWidth
                size="small"
                label="作业名 *"
                value={form.name}
                onChange={(event) => setForm({ ...form, name: event.target.value })}
              />
            </Grid>
            <Grid item xs={12}>
              <TextField
                fullWidth
                size="small"
                label="被评估方"
                value={form.assessorOrg}
                onChange={(event) => setForm({ ...form, assessorOrg: event.target.value })}
              />
            </Grid>
          </Grid>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setOpen(false)}>取消</Button>
          <Button variant="contained" disabled={busy} onClick={submit}>
            {busy ? <CircularProgress size={18} /> : '创建'}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  )
}