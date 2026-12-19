import React, { useState, useEffect, useCallback } from 'react'
import { useNavigate } from 'react-router-dom'
import ReactEChartsCore from 'echarts-for-react/lib/core'
import * as echarts from 'echarts/core'
import { PieChart, LineChart, BarChart } from 'echarts/charts'
import { GridComponent, TooltipComponent, LegendComponent } from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'
import { checkBackendStatus, api } from '../api/client'
import { useActiveCustomer } from '../hooks/useActiveCustomer'
import { getNavStats } from '../utils/navTelemetry'
import { StatGrid, PageHeader, ErrorBanner } from '../components/ui'
import Grid from '@mui/material/Grid'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Typography from '@mui/material/Typography'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import Alert from '@mui/material/Alert'
import CircularProgress from '@mui/material/CircularProgress'
import CheckCircleIcon from '@mui/icons-material/CheckCircle'
import ErrorIcon from '@mui/icons-material/Error'
import CloudUploadIcon from '@mui/icons-material/CloudUpload'
import AssessmentIcon from '@mui/icons-material/Assessment'
import PeopleIcon from '@mui/icons-material/People'
import FolderOpenIcon from '@mui/icons-material/FolderOpen'
import WarningAmberIcon from '@mui/icons-material/WarningAmber'
import TrendingUpIcon from '@mui/icons-material/TrendingUp'
import GppGoodIcon from '@mui/icons-material/GppGood'
import BugReportIcon from '@mui/icons-material/BugReport'
import DownloadIcon from '@mui/icons-material/Download'

// ECharts 用 canvas 渲染，color 里传 CSS var() 不会解析（fillStyle 不支持 var）。
// 仪表板图表里的主题色必须用运行时取值：读 body 上 theme.css 定义的 --os-accent
// 计算值，拿不到时回落亮色主色（首帧渲染时 CSS 尚未注入的兜底）。
export function chartAccent() {
  if (typeof window === 'undefined') return '#3266e3'
  const v = window.getComputedStyle(document.body).getPropertyValue('--os-accent').trim()
  return v || '#3266e3'
}

// 2026-11-04 合并方案 A：仪表板(/) 与企业仪表盘(/enterprise) 合并为单一工作台。
// - 工作台条（快捷入口 / 常用入口 Top10 / 后端状态）保留原样；
// - 数据大盘区整体切换到后端聚合接口 /enterprise/dashboard（租户隔离、真实口径），
//   取代原先前端 3 请求自行聚合 + 硬编码演示图表；
// - /enterprise 路由重定向到 /（App.jsx），导航不再单列企业仪表盘。
echarts.use([PieChart, LineChart, BarChart, GridComponent, TooltipComponent, LegendComponent, CanvasRenderer])

export default function Dashboard() {
  const navigate = useNavigate()
  const customerId = useActiveCustomer()
  const [backendOnline, setBackendOnline] = useState(null)
  const [entData, setEntData] = useState(null)
  const [entError, setEntError] = useState('')
  // 导出失败原因（此前 .catch(() => {}) 静默吞掉，见问题清单第 10 项）
  const [exportError, setExportError] = useState('')
  const [entLoading, setEntLoading] = useState(true)

// 参考前端 dashboard 模式（2026-12-12）：加载逻辑提取为 loadEntData，
// 供 60 秒自动刷新与 ErrorBanner 的【刷新】按钮复用。
  const [entTick, setEntTick] = useState(0)
  const loadEntData = useCallback(() => {
    const qs = customerId ? `?customerId=${encodeURIComponent(customerId)}` : ''
    api.get(`/enterprise/dashboard${qs}`)
      .then((d) => setEntData(d))
      .catch((e) => setEntError(e.message || '加载失败'))
      .finally(() => setEntLoading(false))
  }, [customerId])

  useEffect(() => {
    checkBackendStatus().then(status => {
      setBackendOnline(status.online)
    }).catch(() => {
      setBackendOnline(false)
    })

    loadEntData()
    // 自动刷新：60 秒（参考版 dashboard 同参数）
    const timer = window.setInterval(loadEntData, 60000)
    return () => window.clearInterval(timer)
  }, [customerId, loadEntData, entTick])
  const handleExport = () => {
    const qs = customerId ? `?customerId=${encodeURIComponent(customerId)}` : ''
    setExportError('')
    api.get(`/enterprise/dashboard/export${qs}`).then((d) => {
      if (!d?.csv) {
        setExportError('导出失败：后端未返回 CSV 内容')
        return
      }
      const blob = new Blob([d.csv], { type: 'text/csv;charset=utf-8;' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = d.filename || 'dashboard.csv'
      a.click()
      URL.revokeObjectURL(url)
    }).catch((e) => {
      // 以前这里是 .catch(() => {})：导出失败用户完全无感，以为下载过了
      console.error('导出 CSV 失败:', e)
      setExportError(`导出失败：${e?.message || '未知错误'}，请稍后重试`)
    })
  }

  const navStats = getNavStats(10)

  const quickLinks = [
    { label: '发起扫描', path: '/scans', icon: <CloudUploadIcon color="primary" />, note: '上传制品或仓库扫描' },
    { label: '风险中心', path: '/risks', icon: <WarningAmberIcon color="error" />, note: '查看与处置风险发现' },
    { label: '报告中心', path: '/reports', icon: <AssessmentIcon color="primary" />, note: '综合/整体/技术报告' },
    { label: '客户中心', path: '/customers', icon: <PeopleIcon color="primary" />, note: '客户与软件管理' },
  ]

  const kpi = entData?.kpi || {}
  const trend = entData?.trend || []
  // 例外审批汇总（P3，2026-12-19）：ACTIVE 未闭环例外持续展示——文档 §8.3「例外接受必须
  // 设置有效期并到期复核，在客户级风险汇总中持续展示」的仪表盘落点
  const exceptions = entData?.exceptions || { active: 0, expiringSoon30d: 0, expired: 0 }

  // 后端 severity_distribution 是 rows 数组（[{name,value}]），且 severity 值大小写/中英文混杂；
  // 归一化为 {critical,high,medium,low,info} 供饼图消费（遗留对接问题，2026-11-04 修复）
  const SEV_KEY = {
    critical: 'critical', '极危': 'critical',
    high: 'high', '高危': 'high',
    medium: 'medium', '中危': 'medium',
    low: 'low', '低危': 'low',
    info: 'info', '信息': 'info',
  }
  const severityDist = {}
  for (const row of Array.isArray(entData?.severity_distribution) ? entData.severity_distribution : []) {
    const key = SEV_KEY[String(row.name || '').toLowerCase()] || SEV_KEY[String(row.name || '')] || 'unknown'
    severityDist[key] = (severityDist[key] || 0) + (Number(row.value) || 0)
  }

  // 后端 top_risk_projects 只含 finding_count/critical_count（无评分字段）；
  // level 由真实严重发现数派生，不虚构 0-100 评分
  const topRisk = (Array.isArray(entData?.top_risk_projects) ? entData.top_risk_projects : []).map(r => ({
    ...r,
    level: Number(r.critical_count) > 0 ? 'critical' : (Number(r.finding_count) > 0 ? 'medium' : 'info'),
  }))

  const kpiCards = [
    { label: '项目总数', value: kpi.total_projects, color: 'var(--os-accent)', icon: <FolderOpenIcon />, path: '/projects' },
    { label: '扫描总数', value: kpi.total_scans, color: '#52C41A', icon: <CloudUploadIcon /> },
    { label: '资产总数', value: kpi.total_assets, color: '#722ED1', icon: <BugReportIcon /> },
    { label: '发现总数', value: kpi.total_findings, color: '#F5222D', icon: <WarningAmberIcon />, path: '/risks' },
    { label: '平均评分', value: kpi.overall_avg_score, suffix: '/100', color: '#FA8C16', icon: <TrendingUpIcon /> },
    { label: '合规率', value: kpi.compliance_rate, suffix: '%', color: '#13C2C2', icon: <GppGoodIcon /> },
  ]

  // 风险分布饼图（真实 severity_distribution；只渲染非零等级）
  const pieOption = {
    tooltip: { trigger: 'item', formatter: '{b}: {c} ({d}%)' },
    legend: { bottom: '0%' },
    series: [{
      type: 'pie', radius: ['45%', '70%'], center: ['50%', '46%'],
      avoidLabelOverlap: false,
      itemStyle: { borderRadius: 6, borderColor: '#fff', borderWidth: 2 },
      label: { show: false },
      emphasis: { label: { show: true, fontSize: 14, fontWeight: 'bold' } },
      data: [
        { value: severityDist.critical || 0, name: '严重', itemStyle: { color: '#F5222D' } },
        { value: severityDist.high || 0, name: '高危', itemStyle: { color: '#FA8C16' } },
        { value: severityDist.medium || 0, name: '中危', itemStyle: { color: '#FAAD14' } },
        { value: severityDist.low || 0, name: '低危', itemStyle: { color: '#52C41A' } },
        { value: severityDist.info || 0, name: '信息', itemStyle: { color: chartAccent() } },
      ].filter(d => d.value > 0),
    }],
  }

  // 过去 7 天趋势（真实 scan/finding 计数）
  const lineOption = {
    tooltip: { trigger: 'axis' },
    legend: { data: ['扫描数', '发现数'], bottom: 0 },
    xAxis: { type: 'category', data: trend.map(t => String(t.date || '').slice(5)) },
    yAxis: { type: 'value', minInterval: 1 },
    series: [
      { name: '扫描数', type: 'line', data: trend.map(t => t.scans), smooth: true, lineStyle: { width: 2, color: chartAccent() }, areaStyle: { color: 'rgba(22,119,255,0.1)' } },
      { name: '发现数', type: 'line', data: trend.map(t => t.findings), smooth: true, lineStyle: { width: 2, color: '#F5222D' }, areaStyle: { color: 'rgba(245,34,45,0.1)' } },
    ],
    grid: { left: 60, right: 20, bottom: 50, top: 20 },
  }

  // TOP5 高风险项目：柱值 = 发现总数（真实字段），色 = 有严重发现红 / 仅一般发现橙
  const barOption = {
    tooltip: { trigger: 'axis' },
    xAxis: { type: 'category', data: topRisk.map(p => p.name), axisLabel: { rotate: 20 } },
    yAxis: { type: 'value', minInterval: 1 },
    series: [{
      type: 'bar',
      name: '发现数',
      data: topRisk.map(p => ({
        value: p.finding_count,
        itemStyle: { color: p.level === 'critical' ? '#F5222D' : '#FA8C16' },
      })),
      barWidth: '40%',
      label: { show: true, position: 'top', formatter: (p) => p.value },
    }],
    grid: { left: 50, right: 20, bottom: 50, top: 20 },
  }

  return (
    <Box>
      <Box sx={{ display: 'flex', gap: 1.5, mb: 3 }}>
        {quickLinks.map((q) => (
          <Card
            key={q.path}
            sx={{
              flexGrow: 1, cursor: 'pointer', borderRadius: 2,
              '&:hover': { boxShadow: 6, transform: 'translateY(-2px)' },
              transition: 'all .15s ease',
            }}
            onClick={() => navigate(q.path)}
          >
            <CardContent sx={{ display: 'flex', alignItems: 'center', gap: 1.5, py: 1.5, '&:last-child': { pb: 1.5 } }}>
              {q.icon}
              <Box>
                <Typography variant="body2" sx={{ fontWeight: 600 }}>{q.label}</Typography>
                <Typography variant="caption" sx={{ color: 'text.secondary' }}>{q.note}</Typography>
              </Box>
            </CardContent>
          </Card>
        ))}
      </Box>

      {/* R5 常用入口：本机导航点击统计 Top 10（无数据时提示，不占视觉重心） */}
      {navStats.length > 0 && (
        <Card sx={{ borderRadius: 2, mb: 3 }}>
          <CardContent sx={{ py: 1.5, '&:last-child': { pb: 1.5 } }}>
            <Typography variant="caption" sx={{ color: 'text.secondary', fontWeight: 600 }}>
              常用入口（本机统计 Top {navStats.length}）
            </Typography>
            <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1, mt: 1 }}>
              {navStats.map((s) => (
                <Chip
                  key={s.path}
                  size="small"
                  label={`${s.label} ×${s.count}`}
                  onClick={() => navigate(s.path)}
                  sx={{ cursor: 'pointer', fontSize: 11 }}
                />
              ))}
            </Box>
          </CardContent>
        </Card>
      )}

      {/* 参考前端 dashboard 模式（2026-12-12）：PageHeader 统一页头 + 描述行 */}
      <PageHeader
        title="仪表板"
        description="供应链安全评估总览 · 按当前客户视角统计"
        extra={(
          <>
            <Chip
              label={backendOnline === null ? '检测中...' : backendOnline ? '后端已连接' : '后端未连接'}
              size="small"
              icon={backendOnline ? <CheckCircleIcon /> : backendOnline === false ? <ErrorIcon /> : null}
              sx={{
                fontSize: 11,
                bgcolor: backendOnline === null ? '#f1f5f9' : backendOnline ? '#f0fdf4' : '#fef2f2',
                color: backendOnline === null ? '#64748b' : backendOnline ? '#16a34a' : '#dc2626',
              }}
            />
            <Button variant="outlined" size="small" startIcon={<DownloadIcon />} onClick={handleExport}>
              导出 CSV
            </Button>
          </>
        )}
      >
      </PageHeader>

      {/* 数据大盘（后端聚合真实数据） */}
      {exportError && (
        <Alert severity="error" sx={{ mb: 2 }} onClose={() => setExportError('')} data-testid="export-error">
          {exportError}
        </Alert>
      )}
      {entError ? (
        <ErrorBanner error={`数据加载失败: ${entError}`} onRetry={() => { setEntLoading(true); setEntTick(t => t + 1) }} />
      ) : entLoading ? (
        <Box sx={{ display: 'flex', justifyContent: 'center', alignItems: 'center', height: '30vh', mb: 3 }}>
          <CircularProgress />
        </Box>
      ) : (
        <>
          {/* KPI Cards - 6 cards（真实聚合口径；阶段 B 统一为 os-stat-grid 栅格） */}
          <StatGrid
            columns={6}
            metrics={kpiCards.map((k) => ({
              id: k.label,
              label: k.label,
              value: k.value == null ? '-' : `${k.value}${k.suffix || ''}`,
              icon: k.icon,
              onClick: k.path ? () => navigate(k.path) : undefined,
            }))}
          />

          <Grid container spacing={2}>
            {/* 风险分布（真实） */}
            <Grid item xs={12} md={4}>
              <Card sx={{ borderRadius: 2 }}>
                <CardContent>
                  <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 1 }}>风险分布</Typography>
                  <ReactEChartsCore echarts={echarts} option={pieOption} style={{ height: 280 }} />
                </CardContent>
              </Card>
            </Grid>

            {/* 过去 7 天趋势（真实） */}
            <Grid item xs={12} md={8}>
              <Card sx={{ borderRadius: 2 }}>
                <CardContent>
                  <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 1 }}>过去 7 天趋势</Typography>
                  <ReactEChartsCore echarts={echarts} option={lineOption} style={{ height: 280 }} />
                </CardContent>
              </Card>
            </Grid>

            {/* TOP5 高风险项目（真实） */}
            <Grid item xs={12} md={6}>
              <Card sx={{ borderRadius: 2 }}>
                <CardContent>
                  <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 1 }}>TOP 5 高风险项目</Typography>
                  {topRisk.length === 0 ? (
                    <Typography color="text.secondary" sx={{ py: 4, textAlign: 'center' }}>暂无项目数据</Typography>
                  ) : (
                    <ReactEChartsCore echarts={echarts} option={barOption} style={{ height: 280 }} />
                  )}
                </CardContent>
              </Card>
            </Grid>

            {/* 项目风险汇总（真实） */}
            <Grid item xs={12} md={6}>
              <Card sx={{ borderRadius: 2 }}>
                <CardContent>
                  <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 1 }}>项目风险汇总</Typography>
                  {topRisk.length === 0 ? (
                    <Typography color="text.secondary" sx={{ py: 4, textAlign: 'center' }}>暂无项目数据</Typography>
                  ) : (
                    <Box>
                      {topRisk.map((p, i) => (
                        <Box key={i} sx={{ display: 'flex', alignItems: 'center', gap: 1, py: 1, borderBottom: i < topRisk.length - 1 ? '1px solid' : 'none', borderColor: 'divider' }}>
                          <Chip label={i + 1} size="small" color={p.level === 'critical' ? 'error' : p.level === 'high' ? 'warning' : 'default'} />
                          <Box sx={{ flex: 1 }}>
                            <Typography variant="body2" sx={{ fontWeight: 500 }}>{p.name}</Typography>
                          </Box>
                          <Box sx={{ textAlign: 'right' }}>
                            <Typography variant="body2" sx={{ fontWeight: 600, color: p.critical_count > 0 ? '#F5222D' : '#8C8C8C' }}>
                              {p.finding_count} 项发现
                            </Typography>
                            <Chip
                              label={p.critical_count > 0 ? `严重 ${p.critical_count}` : (p.level === 'info' ? '无发现' : '一般')}
                              size="small"
                              sx={{ bgcolor: p.critical_count > 0 ? '#F5222D' : (p.level === 'info' ? '#BFBFBF' : '#FA8C16'), color: '#fff', fontSize: 11 }}
                            />
                          </Box>
                        </Box>
                      ))}
                      <Button size="small" sx={{ mt: 1 }} onClick={() => navigate('/projects')}>
                        查看全部项目 →
                      </Button>
                    </Box>
                  )}
                </CardContent>
              </Card>
            </Grid>

            {/* 例外审批汇总（P3，2026-12-19）：ACTIVE 例外持续展示（文档 §8.3 口径） */}
            <Grid item xs={12} md={6}>
              <Card sx={{ borderRadius: 2 }} data-testid="dashboard-exceptions-card">
                <CardContent>
                  <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 1 }}>例外审批汇总</Typography>
                  {exceptions.active === 0 && exceptions.expired === 0 ? (
                    <Typography color="text.secondary" sx={{ py: 4, textAlign: 'center' }}>
                      暂无例外审批记录
                    </Typography>
                  ) : (
                    <Box sx={{ display: 'flex', gap: 3, justifyContent: 'space-around', py: 2 }}>
                      <Box sx={{ textAlign: 'center' }}>
                        <Typography variant="h4" sx={{ fontWeight: 700, color: '#FA8C16' }}
                          data-testid="dashboard-exceptions-active">{exceptions.active}</Typography>
                        <Typography variant="caption" color="text.secondary">生效中</Typography>
                      </Box>
                      <Box sx={{ textAlign: 'center' }}>
                        <Typography variant="h4" sx={{ fontWeight: 700, color: '#FAAD14' }}
                          data-testid="dashboard-exceptions-expiring">{exceptions.expiringSoon30d}</Typography>
                        <Typography variant="caption" color="text.secondary">30 天内到期</Typography>
                      </Box>
                      <Box sx={{ textAlign: 'center' }}>
                        <Typography variant="h4" sx={{ fontWeight: 700, color: '#8C8C8C' }}
                          data-testid="dashboard-exceptions-expired">{exceptions.expired}</Typography>
                        <Typography variant="caption" color="text.secondary">已过期</Typography>
                      </Box>
                    </Box>
                  )}
                </CardContent>
              </Card>
            </Grid>
          </Grid>
        </>
      )}
    </Box>
  )
}
