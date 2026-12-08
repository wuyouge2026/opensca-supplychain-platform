import React, { useCallback, useEffect, useMemo, useState } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import Grid from '@mui/material/Grid'
import LinearProgress from '@mui/material/LinearProgress'
import List from '@mui/material/List'
import ListItem from '@mui/material/ListItem'
import ListItemText from '@mui/material/ListItemText'
import CircularProgress from '@mui/material/CircularProgress'
import Alert from '@mui/material/Alert'
import Divider from '@mui/material/Divider'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import RefreshIcon from '@mui/icons-material/Refresh'
import FileDownloadIcon from '@mui/icons-material/FileDownload'
import VisibilityIcon from '@mui/icons-material/Visibility'
import CancelIcon from '@mui/icons-material/Cancel'
import ArchiveIcon from '@mui/icons-material/Archive'
import Dialog from '@mui/material/Dialog'
import DialogTitle from '@mui/material/DialogTitle'
import DialogContent from '@mui/material/DialogContent'
import DialogActions from '@mui/material/DialogActions'
import TextField from '@mui/material/TextField'
import MenuItem from '@mui/material/MenuItem'
import { fetchReports, fetchScanTask, cancelScan, getReportDownloadUrl, downloadWithAuth, attachScanProject, fetchProjects } from '../api/client'
import { formatDateTime } from '../utils'
import { useActiveCustomer } from '../hooks/useActiveCustomer'

const statusMeta = {
  CREATED: { label: '已创建', bg: '#f5f5f5', color: '#8c8c8c' },
  QUEUED: { label: '排队中', bg: '#e6f7ff', color: 'var(--os-accent)' },
  RUNNING: { label: '扫描中', bg: '#fff7e6', color: '#FA8C16' },
  COMPLETED: { label: '已完成', bg: '#f6ffed', color: '#52C41A' },
  FAILED: { label: '失败', bg: '#fff1f0', color: '#F5222D' },
  CANCELLED: { label: '已取消', bg: '#f5f5f5', color: '#8c8c8c' },
}

function Field({ label, value }) {
  return (
    <Grid item xs={12} sm={6} md={4}>
      <Typography variant="caption" sx={{ color: 'text.secondary' }}>{label}</Typography>
      <Typography variant="body2" sx={{ fontWeight: 500, mt: 0.3, wordBreak: 'break-all' }}>{value || '--'}</Typography>
    </Grid>
  )
}

export default function ScanDetail() {
  const { scanId } = useParams()
  const navigate = useNavigate()
  const [scan, setScan] = useState(null)
  const [reports, setReports] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  // R4 事后归档：ADMIN 专属（与后端 AdminGuard 对应）；归档弹窗选择目标项目
  const isAdmin = (() => {
    try {
      return String(JSON.parse(localStorage.getItem('user') || '{}').role || '').toLowerCase() === 'admin'
    } catch {
      return false
    }
  })()
  const [archiving, setArchiving] = useState(false)
  const [archiveProjects, setArchiveProjects] = useState([])
  const [archiveOpen, setArchiveOpen] = useState(false)
  const [archiveTarget, setArchiveTarget] = useState('')
  const [archiveError, setArchiveError] = useState('')
  const customerId = useActiveCustomer()

  const load = useCallback(async () => {
    setError('')
    try {
      const task = await fetchScanTask(scanId)
      setScan(task)
      const reportData = await fetchReports({ scanTaskId: task.id })
      setReports(reportData || [])
    } catch (err) {
      setError(err.message || '加载扫描任务失败')
    } finally {
      setLoading(false)
    }
  }, [scanId])

  useEffect(() => {
    setLoading(true)
    load()
  }, [load])

  useEffect(() => {
    if (!scan || !['CREATED', 'QUEUED', 'RUNNING'].includes(scan.status)) return undefined
    const timer = window.setInterval(load, 5000)
    return () => window.clearInterval(timer)
  }, [load, scan])

  // 打开归档弹窗时拉取项目列表（当前客户视角）
  const openArchiveDialog = () => {
    setArchiveError('')
    setArchiveOpen(true)
    fetchProjects({ customerId })
      .then((list) => setArchiveProjects(list || []))
      .catch(() => setArchiveProjects([]))
  }

  // R4 提交归档：成功后刷新任务详情（project_id 已回填）
  const submitArchive = async () => {
    if (!archiveTarget) {
      setArchiveError('请选择目标项目')
      return
    }
    setArchiving(true)
    setArchiveError('')
    try {
      const result = await attachScanProject(scanId, archiveTarget)
      setArchiveOpen(false)
      setError('')
      window.alert(`归档成功：finding 补挂 ${result.findingsMoved} 条，资产同步 ${result.assetsSynced} 条`)
      await load()
    } catch (err) {
      const status = err?.status || err?.response?.status
      const msg = err?.message || err?.response?.data?.message || ''
      setArchiveError(status === 409
        ? `该任务已关联项目（${msg || '无需重复归档'}）`
        : `归档失败：${msg || err.message || '未知错误'}`)
    } finally {
      setArchiving(false)
    }
  }

  const summary = scan?.summary || {}
  const meta = statusMeta[scan?.status] || { label: scan?.status || '--', bg: '#f5f5f5', color: '#8c8c8c' }
  const reportFormats = useMemo(() => (scan?.formats || []).join(', '), [scan])
  const logs = useMemo(() => {
    if (!scan) return []
    const items = [
      { time: scan.createdAt, msg: `任务创建，业务编号 ${scan.businessTaskId}` },
      scan.scannerTaskId ? { time: scan.updatedAt, msg: `扫描引擎任务 ${scan.scannerTaskId}` } : null,
      scan.status ? { time: scan.updatedAt, msg: `状态更新为 ${meta.label}，进度 ${scan.progress || 0}%` } : null,
      scan.resultObjectKey ? { time: scan.updatedAt, msg: `结果对象已生成：${scan.resultObjectKey}` } : null,
      reports.length ? { time: scan.updatedAt, msg: `已生成 ${reports.length} 个报告文件` } : null,
      scan.errorMessage ? { time: scan.updatedAt, msg: `错误：${scan.errorMessage}` } : null,
    ]
    return items.filter(Boolean)
  }, [meta.label, reports.length, scan])

  if (loading) {
    return <Box sx={{ display: 'flex', justifyContent: 'center', py: 8 }}><CircularProgress /></Box>
  }

  if (error) {
    return (
      <Box>
        <Button startIcon={<ArrowBackIcon />} onClick={() => navigate('/scans')} sx={{ textTransform: 'none', mb: 2, color: 'text.secondary' }}>
          返回扫描列表
        </Button>
        <Alert severity="error">{error}</Alert>
      </Box>
    )
  }

  if (!scan) return null

  return (
    <Box>
      <Button startIcon={<ArrowBackIcon />} onClick={() => navigate('/scans')} sx={{ textTransform: 'none', mb: 2, color: 'text.secondary' }}>
        返回扫描列表
      </Button>
      <Card sx={{ borderRadius: 2, mb: 2.5 }}>
        <CardContent>
          <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2 }}>
            <Box>
              <Typography variant="h5" sx={{ fontWeight: 600 }}>{scan.projectName || scan.sourceObjectName || '扫描任务'} #{scan.id}</Typography>
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>{scan.businessTaskId}</Typography>
            </Box>
            <Box sx={{ display: 'flex', gap: 1 }}>
              <Button variant="outlined" startIcon={<RefreshIcon />} size="small" onClick={load} sx={{ textTransform: 'none', borderRadius: 6 }}>刷新</Button>
              {['CREATED', 'QUEUED', 'RUNNING'].includes(scan?.status) && (
                <Button
                  variant="outlined"
                  color="error"
                  startIcon={<CancelIcon />}
                  size="small"
                  onClick={async () => {
                    try {
                      await cancelScan(scanId);
                      await load();
                    } catch (err) {
                      setError(err.message || '取消失败');
                    }
                  }}
                  sx={{ textTransform: 'none', borderRadius: 6 }}
                >
                  取消扫描
                </Button>
              )}
              {/* R4 事后归档：仅 ADMIN + 已完成 + 未关联项目时展示 */}
              {isAdmin && scan?.status === 'COMPLETED' && !scan?.projectId && (
                <Button
                  variant="outlined"
                  startIcon={<ArchiveIcon />}
                  size="small"
                  onClick={openArchiveDialog}
                  sx={{ textTransform: 'none', borderRadius: 6 }}
                >
                  关联到项目
                </Button>
              )}
              <Button variant="contained" size="small" sx={{ textTransform: 'none', borderRadius: 6 }} onClick={() => navigate('/scans/' + scanId + '/result')}>查看结果</Button>
            </Box>
          </Box>
          {/* R4 归档弹窗：选择目标项目 → attach-project 接口 */}
          <Dialog open={archiveOpen} onClose={() => setArchiveOpen(false)} maxWidth="xs" fullWidth>
            <DialogTitle sx={{ fontSize: 16, fontWeight: 600 }}>关联到项目（事后归档）</DialogTitle>
            <DialogContent>
              <Typography variant="body2" sx={{ color: 'text.secondary', mb: 2 }}>
                把本任务与它的 {summary.total_findings ?? summary.totalFindings ?? 0} 条发现挂到指定项目，
                并按组件清单补跑资产同步。操作仅管理员可用，审计留痕。
              </Typography>
              <TextField
                select
                fullWidth
                label="目标项目"
                value={archiveTarget}
                onChange={(e) => setArchiveTarget(e.target.value)}
                size="small"
              >
                {archiveProjects.map((p) => (
                  <MenuItem key={p.id} value={String(p.id)}>{p.name}</MenuItem>
                ))}
                {archiveProjects.length === 0 && (
                  <MenuItem disabled>（当前客户视角下暂无项目）</MenuItem>
                )}
              </TextField>
              {archiveError && (
                <Alert severity="error" sx={{ mt: 2 }}>{archiveError}</Alert>
              )}
            </DialogContent>
            <DialogActions>
              <Button onClick={() => setArchiveOpen(false)} sx={{ textTransform: 'none' }}>取消</Button>
              <Button
                variant="contained"
                disabled={archiving || !archiveTarget}
                onClick={submitArchive}
                sx={{ textTransform: 'none' }}
              >
                {archiving ? '归档中…' : '确认归档'}
              </Button>
            </DialogActions>
          </Dialog>
          <Grid container spacing={2}>
            <Grid item xs={4} sm={2}>
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>状态</Typography>
              <Chip label={meta.label} size="small" sx={{ bgcolor: meta.bg, color: meta.color, fontSize: 11, mt: 0.3, display: 'block', width: 'fit-content' }} />
            </Grid>
            <Grid item xs={4} sm={3}>
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>
                进度{scan.progress || 0}%
              </Typography>
              <LinearProgress variant="determinate" value={scan.progress || 0} sx={{ mt: 0.5, height: 6, borderRadius: 3 }} />
              {scan.summaryJson?.stageMessage && ['CREATED', 'QUEUED', 'RUNNING'].includes(scan.status) && (
                <Typography variant="caption" sx={{ display: 'block', color: 'text.secondary', fontSize: 11, mt: 0.3 }}>
                  {scan.summaryJson.stageMessage}
                </Typography>
              )}
            </Grid>
            <Grid item xs={4} sm={2}>
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>报告格式</Typography>
              <Typography variant="body2" sx={{ fontWeight: 500, fontSize: 13 }}>{reportFormats || '--'}</Typography>
            </Grid>
            <Grid item xs={3} sm={2}>
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>组件</Typography>
              <Typography variant="body2" sx={{ fontWeight: 500 }}>{summary.total_components ?? summary.totalComponents ?? '--'}</Typography>
            </Grid>
            <Grid item xs={3} sm={2}>
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>发现</Typography>
              <Typography variant="body2" sx={{ fontWeight: 500, color: (summary.total_findings ?? summary.totalFindings ?? 0) > 10 ? '#F5222D' : 'inherit' }}>{summary.total_findings ?? summary.totalFindings ?? '--'}</Typography>
            </Grid>
            <Grid item xs={3} sm={2}>
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>综合评分</Typography>
              <Typography variant="body2" sx={{ fontWeight: 700, color: (summary.overall_score ?? summary.overallScore ?? 100) < 60 ? '#F5222D' : '#52C41A' }}>{summary.overall_score ?? summary.overallScore ?? '--'}</Typography>
            </Grid>
          </Grid>
        </CardContent>
      </Card>
      <Card sx={{ borderRadius: 2, mb: 2.5 }}>
        <CardContent>
          <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1.5 }}>任务信息</Typography>
          <Grid container spacing={2}>
            <Field label="源文件" value={scan.sourceObjectName} />
            <Field label="输入对象" value={scan.inputObjectKey} />
            <Field label="输出前缀" value={scan.outputPrefix} />
            <Field label="扫描任务编号" value={scan.scannerTaskId} />
            <Field label="创建时间" value={formatDateTime(scan.createdAt)} />
            <Field label="更新时间" value={formatDateTime(scan.updatedAt)} />
            {scan.errorMessage && <Field label="错误信息" value={scan.errorMessage} />}
          </Grid>
        </CardContent>
      </Card>
      <Card sx={{ borderRadius: 2, mb: 2.5 }}>
        <CardContent>
          <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1.5 }}>报告文件</Typography>
          {reports.length === 0 ? (
            <Typography variant="body2" sx={{ color: 'text.secondary' }}>暂无报告文件</Typography>
          ) : (
            <List dense sx={{ bgcolor: '#FAFAFA', borderRadius: 1 }}>
              {reports.map((report, index) => (
                <React.Fragment key={report.id}>
                  {index > 0 && <Divider component="li" />}
                  <ListItem
                    secondaryAction={
                      <Box sx={{ display: 'flex', gap: 0.5 }}>
                        <Button size="small" variant="outlined" startIcon={<VisibilityIcon />} onClick={() => navigate(`/reports/${report.id}/preview`)}>查看</Button>
                        <Button size="small" startIcon={<FileDownloadIcon />} onClick={() => downloadWithAuth(getReportDownloadUrl(report.id))}>下载</Button>
                      </Box>
                    }
                  >
                    <ListItemText
                      primary={<Typography variant="body2" sx={{ fontWeight: 500 }}>{report.name}</Typography>}
                      secondary={`${(report.format || '').toUpperCase()} | ${formatDateTime(report.createdAt)}`}
                    />
                  </ListItem>
                </React.Fragment>
              ))}
            </List>
          )}
        </CardContent>
      </Card>
      <Card sx={{ borderRadius: 2 }}>
        <CardContent>
          <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1.5 }}>扫描日志</Typography>
          <List dense sx={{ bgcolor: '#FAFAFA', borderRadius: 1, maxHeight: 300, overflow: 'auto' }}>
            {logs.map((log, i) => (
              <ListItem key={i} sx={{ py: 0.3, borderBottom: '1px solid #f0f0f0' }}>
                <ListItemText primary={<Typography variant="caption" sx={{ fontFamily: 'monospace', fontSize: 12 }}>[{formatDateTime(log.time)}] {log.msg}</Typography>} />
              </ListItem>
            ))}
          </List>
        </CardContent>
      </Card>
    </Box>
  )
}