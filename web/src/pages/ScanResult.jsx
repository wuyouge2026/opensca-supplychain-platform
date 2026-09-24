import React, { useEffect, useState } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import Grid from '@mui/material/Grid'
import LinearProgress from '@mui/material/LinearProgress'
import CircularProgress from '@mui/material/CircularProgress'
import Alert from '@mui/material/Alert'
import ReactEChartsCore from 'echarts-for-react/lib/core'
import QaxdChart from '../charts/QaxdChart'
import * as echarts from 'echarts/core'
import { PieChart, BarChart } from 'echarts/charts'
import { GridComponent, TooltipComponent, LegendComponent } from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import { fetchReports, fetchScanTask, getReportDownloadUrl, downloadWithAuth, fetchSbomByScanTask, fetchFindings } from '../api/client'
import EnginePanels from '../components/EnginePanels'

echarts.use([PieChart, BarChart, GridComponent, TooltipComponent, LegendComponent, CanvasRenderer])

export default function ScanResult() {
  const { scanId } = useParams()
  const navigate = useNavigate()
  const [scan, setScan] = useState(null)
  const [reports, setReports] = useState([])
  const [findings, setFindings] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  /**
   * 查看 SBOM：按扫描任务查它登记过的 SBOM 记录，有则进详情，没有则给出可读提示。
   *
   * 为什么不在前端拼 SBOM id：SBOM 与扫描任务是两条独立记录，只有服务端的
   * scanTaskId 过滤查询才能拿到本租户下的正确记录。
   */
  const openSbom = async () => {
    setNotice('')
    try {
      const list = await fetchSbomByScanTask(scanId)
      const target = (list || [])[0]
      if (!target) {
        setNotice('这个扫描任务还没有登记 SBOM，可在「SBOM 中心」生成并登记。')
        return
      }
      navigate(`/sbom/${target.id}`)
    } catch (err) {
      setNotice(err.message || 'SBOM 信息加载失败')
    }
  }

  useEffect(() => {
    async function load() {
      try {
        const task = await fetchScanTask(scanId)
        setScan(task)
        setReports(await fetchReports({ scanTaskId: task.id }))
        // 本次扫描的发现：按引擎分块用它（只按项目过滤会混入同项目其他次扫描的发现）
        setFindings(await fetchFindings({ scanTaskId: task.id }))
      } catch (err) {
        setError(err.message || '加载扫描结果失败')
      } finally {
        setLoading(false)
      }
    }
    load()
  }, [scanId])

  if (loading) {
    return <Box sx={{ display: 'flex', justifyContent: 'center', py: 8 }}><CircularProgress /></Box>
  }

  if (error) {
    return (
      <Box>
        <Button startIcon={<ArrowBackIcon />} onClick={() => navigate('/scans/' + scanId)} sx={{ textTransform: 'none', mb: 2, color: 'text.secondary' }}>返回扫描详情</Button>
        <Alert severity="error">{error}</Alert>
      </Box>
    )
  }

  const summary = scan?.summary || {}
  const r = {
    project: scan?.projectName || scan?.sourceObjectName || `扫描任务 #${scan?.id || scanId}`,
    score: summary.overall_score ?? summary.overallScore ?? 0,
    level: summary.overall_level ?? summary.overallLevel ?? scan?.status ?? '--',
    components: summary.total_components ?? summary.totalComponents ?? 0,
    findings: summary.total_findings ?? summary.totalFindings ?? 0,
  }
  const firstReport = reports?.[0]

  const sevCritical = summary.critical ?? summary.critical_count ?? 0
  const sevHigh = summary.high ?? summary.high_count ?? 0
  const sevMedium = summary.medium ?? summary.medium_count ?? 0
  const sevLow = summary.low ?? summary.low_count ?? 0
  const hasActualData = sevCritical > 0 || sevHigh > 0 || sevMedium > 0 || sevLow > 0

  const severityPieOption = {
    tooltip: { trigger: 'item' },
    series: [{
      type: 'pie', radius: ['50%', '70%'],
      data: hasActualData ? [
        { value: sevCritical, name: '极危', itemStyle: { color: '#FF3333' } },
        { value: sevHigh, name: '高危', itemStyle: { color: '#E62D2D' } },
        { value: sevMedium, name: '中危', itemStyle: { color: '#FF8000' } },
        { value: sevLow, name: '低危', itemStyle: { color: '#339900' } },
      ].filter(d => d.value > 0) : [
        { value: r.findings || 1, name: '总发现', itemStyle: { color: '#2D6BE6' } },
      ]
    }],
  }

  const engineBarOption = {
    tooltip: { trigger: 'axis' }, grid: { top: 10, right: 20, bottom: 20, left: 40 },
    xAxis: { type: 'category', data: ['Pipeline', 'External'], axisLabel: { fontSize: 11 } },
    yAxis: { type: 'value', axisLabel: { fontSize: 11 } },
    series: [{ type: 'bar', barWidth: 30, data: [
      { value: r.findings || 0, itemStyle: { color: '#2D6BE6' } },
      { value: 0, itemStyle: { color: '#339900' } },
    ]}],
  }

  return (
    <Box>
      <Button startIcon={<ArrowBackIcon />} onClick={() => navigate('/scans/' + scanId)} sx={{ textTransform: 'none', mb: 2, color: 'text.secondary' }}>返回扫描详情</Button>
      {notice && <Alert severity="warning" sx={{ mb: 2 }} onClose={() => setNotice('')}>{notice}</Alert>}
      <Card sx={{ borderRadius: 2, mb: 2.5 }}>
        <CardContent>
          <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 2 }}>
            <Typography variant="h5" sx={{ fontWeight: 600 }}>{r.project} 扫描结果</Typography>
            <Box sx={{ display: 'flex', gap: 1 }}>
              <Button variant="contained" size="small" disabled={!firstReport} onClick={() => firstReport && downloadWithAuth(getReportDownloadUrl(firstReport.id))} sx={{ textTransform: 'none', borderRadius: 6 }}>下载报告</Button>
              <Button variant="outlined" size="small" aria-label="result-view-sbom" onClick={openSbom} sx={{ textTransform: 'none', borderRadius: 6 }}>查看 SBOM</Button>
            </Box>
          </Box>
          <Grid container spacing={2}>
            <Grid item xs={3}><Typography variant="caption" sx={{ color: 'text.secondary' }}>综合评分</Typography><Typography variant="h4" sx={{ fontWeight: 700, color: r.score < 60 ? '#FF3333' : r.score < 80 ? '#FF8000' : '#339900' }}>{r.score}</Typography></Grid>
            <Grid item xs={3}><Typography variant="caption" sx={{ color: 'text.secondary' }}>组件数</Typography><Typography variant="h4" sx={{ fontWeight: 700, color: '#2D6BE6' }}>{r.components}</Typography></Grid>
            <Grid item xs={3}><Typography variant="caption" sx={{ color: 'text.secondary' }}>发现总数</Typography><Typography variant="h4" sx={{ fontWeight: 700, color: r.findings > 10 ? '#FF3333' : '#339900' }}>{r.findings}</Typography></Grid>
            <Grid item xs={3}><Typography variant="caption" sx={{ color: 'text.secondary' }}>风险等级</Typography><Chip label={r.level} size="small" sx={{ bgcolor: r.level === 'critical' ? 'rgba(255, 51, 51, 0.10)' : 'rgba(255, 128, 0, 0.10)', color: r.level === 'critical' ? '#E62D2D' : '#FF8000', fontWeight: 600, mt: 0.5 }} /></Grid>
          </Grid>
        </CardContent>
      </Card>
      <Grid container spacing={2}>
        <Grid item xs={12} md={6}>
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1 }}>风险等级分布</Typography>
              <QaxdChart echarts={echarts} option={severityPieOption} style={{ height: 240 }} />
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} md={6}>
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1 }}>引擎发现数</Typography>
              <QaxdChart echarts={echarts} option={engineBarOption} style={{ height: 240 }} />
              {/* 按引擎分块：每个检测组件一块（0 条也显示，“没开”与“0 条”分得清） */}
              <EnginePanels findings={findings} />
            </CardContent>
          </Card>
        </Grid>
      </Grid>
    </Box>
  )
}