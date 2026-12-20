import React, { useEffect, useState } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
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
import * as echarts from 'echarts/core'
import { PieChart, BarChart } from 'echarts/charts';
import { GridComponent, TooltipComponent, LegendComponent } from 'echarts/components';
import { CanvasRenderer } from 'echarts/renderers';
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import { fetchReports, fetchScanTask, getReportDownloadUrl, downloadWithAuth, fetchSbomByScanTask, fetchFindings } from '../api/client';
import EnginePanels from '../components/EnginePanels'

echarts.use([PieChart, BarChart, GridComponent, TooltipComponent, LegendComponent, CanvasRenderer])

/** 引擎覆盖里的 stage → 展示名（与扫描器 engine_coverage.stage 对应）。 */
const ENGINE_COVERAGE_LABELS = {
  dast_precheck: 'DAST 预检',
  trivy: 'Trivy',
  semgrep: 'Semgrep',
  depreach: 'Depreach',
  osvscanner: 'OSV-Scanner',
  jelly: 'Jelly',
  dast: 'DAST 动态扫描',
  iast: 'IAST 运行时',
  fuzzing: '模糊测试',
  code_clone: '代码克隆',
  secret: '密钥检测',
  provenance: 'provenance',
  misconfig: '配置检查',
  zizmor: 'CI 工作流',
  activityCheck: '维护活跃度评分',
  containerCheck: '容器配置检查',
  versionPolicy: '版本策略检测',
}

function coverageLabel(stage) {
  return ENGINE_COVERAGE_LABELS[stage] || stage || '未知引擎'
}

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
  // 引擎覆盖（P0-3 上报，P1-4 展示）：区分「已运行/未运行/未启用」，
  // 避免把「引擎没数据源而 0 条」读成「没问题」。
  const engineCoverage = Array.isArray(summary.engine_coverage) ? summary.engine_coverage : []

  const severityPieOption = {
    tooltip: { trigger: 'item' },
    series: [{
      type: 'pie', radius: ['50%', '70%'],
      data: hasActualData ? [
        { value: sevCritical, name: '极危', itemStyle: { color: '#A8071A' } },
        { value: sevHigh, name: '高危', itemStyle: { color: '#CF1322' } },
        { value: sevMedium, name: '中危', itemStyle: { color: '#FA8C16' } },
        { value: sevLow, name: '低危', itemStyle: { color: '#52C41A' } },
      ].filter(d => d.value > 0) : (r.findings > 0 ? [
        { value: r.findings, name: '总发现', itemStyle: { color: 'var(--os-accent)' } },
      ] : [])
    }],
  }

  const engineBarOption = {
    tooltip: { trigger: 'axis' }, grid: { top: 10, right: 20, bottom: 20, left: 40 },
    xAxis: { type: 'category', data: ['Pipeline', 'External'], axisLabel: { fontSize: 11 } },
    yAxis: { type: 'value', axisLabel: { fontSize: 11 } },
    series: [{ type: 'bar', barWidth: 30, data: [
      { value: r.findings || 0, itemStyle: { color: 'var(--os-accent)' } },
      { value: 0, itemStyle: { color: '#52C41A' } },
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
            <Grid item xs={3}><Typography variant="caption" sx={{ color: 'text.secondary' }}>综合评分</Typography><Typography variant="h4" sx={{ fontWeight: 700, color: r.score < 60 ? '#F5222D' : r.score < 80 ? '#FA8C16' : '#52C41A' }}>{r.score}</Typography></Grid>
            <Grid item xs={3}><Typography variant="caption" sx={{ color: 'text.secondary' }}>组件数</Typography><Typography variant="h4" sx={{ fontWeight: 700, color: 'var(--os-accent)' }}>{r.components}</Typography></Grid>
            <Grid item xs={3}><Typography variant="caption" sx={{ color: 'text.secondary' }}>发现总数</Typography><Typography variant="h4" sx={{ fontWeight: 700, color: r.findings > 10 ? '#F5222D' : '#52C41A' }}>{r.findings}</Typography></Grid>
            <Grid item xs={3}><Typography variant="caption" sx={{ color: 'text.secondary' }}>风险等级</Typography><Chip label={r.level} size="small" sx={{ bgcolor: r.level === 'critical' ? '#fff1f0' : '#fff7e6', color: r.level === 'critical' ? '#CF1322' : '#FA8C16', fontWeight: 600, mt: 0.5 }} /></Grid>
          </Grid>
        </CardContent>
      </Card>
      <Grid container spacing={2}>
        <Grid item xs={12} md={6}>
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1 }}>风险等级分布</Typography>
              <ReactEChartsCore echarts={echarts} option={severityPieOption} style={{ height: 240 }} />
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} md={6}>
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1 }}>引擎发现数</Typography>
              <ReactEChartsCore echarts={echarts} option={engineBarOption} style={{ height: 240 }} />
              {/* 按引擎分块：每个检测组件一块（0 条也显示，“没开”与“0 条”分得清） */}
              <EnginePanels findings={findings} />
            </CardContent>
          </Card>
        </Grid>
      </Grid>
      {engineCoverage.length > 0 && (
        <Card sx={{ borderRadius: 2, mt: 2.5 }} data-testid="engine-coverage">
          <CardContent>
            <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1 }}>引擎覆盖</Typography>
            <Grid container spacing={1}>
              {engineCoverage.map((item, index) => {
                const ran = Boolean(item?.ran)
                const findings = Number(item?.findings) || 0
                const reason = typeof item?.error === 'string' ? item.error : ''
                const disabled = !ran && reason === '未启用'
                return (
                  <Grid item xs={12} sm={6} md={4} key={`${item?.stage || 'stage'}-${index}`}>
                    <Box sx={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 0.75 }}>
                      <Chip size="small" label={coverageLabel(item?.stage)} variant="outlined" />
                      <Typography
                        variant="body2"
                        color={ran ? 'success.main' : disabled ? 'text.secondary' : 'warning.main'}
                      >
                        {ran ? `已运行 · ${findings} 条` : disabled ? '未启用' : '未运行'}
                      </Typography>
                      {!ran && !disabled && reason ? (
                        <Typography variant="caption" color="text.secondary">{reason}</Typography>
                      ) : null}
                      {ran && item?.note ? (
                        <Typography variant="caption" color="text.secondary">{item.note}</Typography>
                      ) : null}
                    </Box>
                  </Grid>
                )
              })}
            </Grid>
          </CardContent>
        </Card>
      )}
    </Box>
  )
}