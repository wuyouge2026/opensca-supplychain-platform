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
import { fetchReports, fetchScanTask, cancelScan, getReportDownloadUrl, downloadWithAuth } from '../api/client'
import { formatDateTime } from '../utils'

const statusMeta = {
  CREATED: { label: '已创建', bg: '#F2F2F2', color: '#999999' },
  QUEUED: { label: '排队中', bg: 'rgba(45, 107, 230, 0.10)', color: '#2D6BE6' },
  RUNNING: { label: '扫描中', bg: 'rgba(255, 128, 0, 0.10)', color: '#FF8000' },
  COMPLETED: { label: '已完成', bg: 'rgba(51, 153, 0, 0.10)', color: '#339900' },
  FAILED: { label: '失败', bg: 'rgba(255, 51, 51, 0.10)', color: '#FF3333' },
  CANCELLED: { label: '已取消', bg: '#F2F2F2', color: '#999999' },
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

  const summary = scan?.summary || {}
  // 检测器状态：未启用 / 不可用（带原因）/ 已启用（含命中数）。
  // 为什么要它：三种完全不同的情况在界面上都是一个「0 条」，用户会把「没查」读成「没问题」。
  const detectorStatus = Object.values(summary.detector_status || summary.detectorStatus || {})
  const detectorStateStyle = (state) => ({
    ready: { label: '已启用', color: '#339900' },
    not_enabled: { label: '未启用', color: '#999999' },
    unavailable: { label: '不可用', color: '#FF8000' },
  }[state] || { label: state || '未知', color: '#999999' })
  const meta = statusMeta[scan?.status] || { label: scan?.status || '--', bg: '#F2F2F2', color: '#999999' }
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
              <Button variant="contained" size="small" sx={{ textTransform: 'none', borderRadius: 6 }} onClick={() => navigate('/scans/' + scanId + '/result')}>查看结果</Button>
            </Box>
          </Box>
          <Grid container spacing={2}>
            <Grid item xs={4} sm={2}>
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>状态</Typography>
              <Chip label={meta.label} size="small" sx={{ bgcolor: meta.bg, color: meta.color, fontSize: 11, mt: 0.3, display: 'block', width: 'fit-content' }} />
            </Grid>
            <Grid item xs={4} sm={2}>
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>进度</Typography>
              <LinearProgress variant="determinate" value={scan.progress || 0} sx={{ mt: 0.5, height: 6, borderRadius: 3 }} />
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
              <Typography variant="body2" sx={{ fontWeight: 500, color: (summary.total_findings ?? summary.totalFindings ?? 0) > 10 ? '#FF3333' : 'inherit' }}>{summary.total_findings ?? summary.totalFindings ?? '--'}</Typography>
            </Grid>
            <Grid item xs={3} sm={2}>
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>综合评分</Typography>
              <Typography variant="body2" sx={{ fontWeight: 700, color: (summary.overall_score ?? summary.overallScore ?? 100) < 60 ? '#FF3333' : '#339900' }}>{summary.overall_score ?? summary.overallScore ?? '--'}</Typography>
            </Grid>
          </Grid>
          {/* G-16：评价结论（pass|warn|block）—— CI 门禁与人工验收共用同一口径 */}
          {summary.verdict && summary.verdict.level && (
            <Box sx={{ mt: 1.5, pt: 1.5, borderTop: '1px dashed #eee' }}>
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>评价结论</Typography>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mt: 0.5, flexWrap: 'wrap' }}>
                <Chip
                  size="small"
                  label={{ pass: 'PASS 通过', warn: 'WARN 预警', block: 'BLOCK 拦截' }[summary.verdict.level] || summary.verdict.level}
                  sx={{
                    bgcolor: { block: '#FF3333', warn: '#FF9900', pass: '#339900' }[summary.verdict.level] || '#999999',
                    color: '#fff', fontWeight: 600,
                  }}
                />
                <Typography variant="body2" sx={{ wordBreak: 'break-all' }}>{summary.verdict.reason}</Typography>
              </Box>
            </Box>
          )}
          {/* G-15：合规框架条款覆盖（由本轮扫描真实证据推导，未覆盖如实显示） */}
          {(summary.compliance_mapping?.frameworks || []).length > 0 && (
            <Box sx={{ mt: 1.5, pt: 1.5, borderTop: '1px dashed #eee' }}>
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>
                合规框架覆盖（未覆盖条款 {summary.compliance_mapping.uncovered_total ?? 0} 项）
              </Typography>
              <Box sx={{ display: 'flex', gap: 1, mt: 0.5, flexWrap: 'wrap' }}>
                {summary.compliance_mapping.frameworks.map((fw) => (
                  <Chip
                    key={fw.id}
                    size="small"
                    variant="outlined"
                    label={`${fw.name}：${Math.round((fw.covered_ratio || 0) * 100)}%`}
                  />
                ))}
              </Box>
            </Box>
          )}
          {detectorStatus.length > 0 && (
            <Box sx={{ mt: 1.5, pt: 1.5, borderTop: '1px dashed #eee' }}>
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>
                检测器状态（解释「0 条」到底意味着什么）
              </Typography>
              {detectorStatus.map((d, i) => {
                const style = detectorStateStyle(d.state)
                return (
                  <Box key={d.ruleId || d.rule_id || i} sx={{ mt: 0.75 }}>
                    <Typography variant="body2" sx={{ fontWeight: 500, fontSize: 13 }}>
                      {d.ruleName || d.rule_name || '检测器'}：
                      <Box component="span" sx={{ color: style.color, ml: 0.5, fontWeight: 600 }}>{style.label}</Box>
                      {d.state === 'ready' ? <span style={{ color: '#999999' }}>{`　本次命中 ${d.hits || 0} 条`}</span> : null}
                    </Typography>
                    {(d.reason || (d.state === 'ready' && !(d.hits > 0))) && (
                      <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block', wordBreak: 'break-all' }}>
                        {d.reason || '已启用但没有命中：仅代表本次扫描未发现恶意包，不能推断没有风险。'}
                      </Typography>
                    )}
                  </Box>
                )
              })}
            </Box>
          )}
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
              <ListItem key={i} sx={{ py: 0.3, borderBottom: '1px solid #F2F2F2' }}>
                <ListItemText primary={<Typography variant="caption" sx={{ fontFamily: 'monospace', fontSize: 12 }}>[{formatDateTime(log.time)}] {log.msg}</Typography>} />
              </ListItem>
            ))}
          </List>
        </CardContent>
      </Card>
    </Box>
  )
}