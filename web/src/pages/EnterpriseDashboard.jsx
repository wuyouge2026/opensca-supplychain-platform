import React, { useState, useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import ReactEChartsCore from 'echarts-for-react/lib/core'
import QaxdChart from '../charts/QaxdChart'
import * as echarts from 'echarts/core'
import { PieChart, LineChart, BarChart } from 'echarts/charts'
import { GridComponent, TooltipComponent, TitleComponent, LegendComponent } from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'
import Grid from '@mui/material/Grid'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Typography from '@mui/material/Typography'
import Box from '@mui/material/Box'
import Chip from '@mui/material/Chip'
import Button from '@mui/material/Button'
import Alert from '@mui/material/Alert'
import CircularProgress from '@mui/material/CircularProgress'

import FolderOpenIcon from '@mui/icons-material/FolderOpen'
import WarningAmberIcon from '@mui/icons-material/WarningAmber'
import CloudUploadIcon from '@mui/icons-material/CloudUpload'
import TrendingUpIcon from '@mui/icons-material/TrendingUp'
import GppGoodIcon from '@mui/icons-material/GppGood'
import BugReportIcon from '@mui/icons-material/BugReport'
import DownloadIcon from '@mui/icons-material/Download'

import { api } from '../api/client'
import { severityColor } from '../utils'

echarts.use([PieChart, LineChart, BarChart, GridComponent, TooltipComponent, TitleComponent, LegendComponent, CanvasRenderer])

export default function EnterpriseDashboard() {
  const navigate = useNavigate()
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    api.get('/enterprise/dashboard')
      .then((d) => setData(d))
      .catch((e) => setError(e.message || '加载失败'))
      .finally(() => setLoading(false))
  }, [])

  const handleExport = () => {
    api.get('/enterprise/dashboard/export').then((d) => {
      if (d.csv) {
        const blob = new Blob([d.csv], { type: 'text/csv;charset=utf-8;' })
        const url = URL.createObjectURL(blob)
        const a = document.createElement('a')
        a.href = url
        a.download = d.filename || 'dashboard.csv'
        a.click()
        URL.revokeObjectURL(url)
      }
    }).catch(() => {})
  }

  if (loading) {
    return <Box sx={{ display: 'flex', justifyContent: 'center', alignItems: 'center', height: '60vh' }}>
      <CircularProgress />
    </Box>
  }

  if (error) {
    return <Alert severity="warning" sx={{ m: 2 }}>数据加载失败: {error}</Alert>
  }

  const kpi = data?.kpi || {}
  const severityDist = data?.severity_distribution || {}
  const trend = data?.trend || []
  const topRisk = data?.top_risk_projects || []

  const kpiCards = [
    { label: '项目总数', value: kpi.total_projects, color: '#2D6BE6', icon: <FolderOpenIcon /> },
    { label: '扫描总数', value: kpi.total_scans, color: '#339900', icon: <CloudUploadIcon /> },
    { label: '资产总数', value: kpi.total_assets, color: '#3377FF', icon: <BugReportIcon /> },
    { label: '发现总数', value: kpi.total_findings, color: '#FF3333', icon: <WarningAmberIcon /> },
    { label: '平均评分', value: kpi.overall_avg_score, suffix: '/100', color: '#FF8000', icon: <TrendingUpIcon /> },
    { label: '合规率', value: kpi.compliance_rate, suffix: '%', color: '#3377FF', icon: <GppGoodIcon /> },
  ]

  // 风险分布饼图
  const pieOption = {
    tooltip: { trigger: 'item', formatter: '{b}: {c} ({d}%)' },
    series: [{
      type: 'pie', radius: ['40%', '70%'], center: ['50%', '55%'],
      data: [
        { value: severityDist.critical || 0, name: '严重', itemStyle: { color: '#FF3333' } },
        { value: severityDist.high || 0, name: '高危', itemStyle: { color: '#FF8000' } },
        { value: severityDist.medium || 0, name: '中危', itemStyle: { color: '#FF8000' } },
        { value: severityDist.low || 0, name: '低危', itemStyle: { color: '#339900' } },
        { value: severityDist.info || 0, name: '信息', itemStyle: { color: '#2D6BE6' } },
      ].filter(d => d.value > 0),
      label: { formatter: '{b}: {d}%' },
      emphasis: { itemStyle: { shadowBlur: 10, shadowOffsetX: 0, shadowColor: 'rgba(0,0,0,0.5)' } },
    }],
  }

  // 趋势折线图
  const lineOption = {
    tooltip: { trigger: 'axis' },
    legend: { data: ['扫描数', '发现数'], bottom: 0 },
    xAxis: { type: 'category', data: trend.map(t => t.date.slice(5)) },
    yAxis: { type: 'value', minInterval: 1 },
    series: [
      { name: '扫描数', type: 'line', data: trend.map(t => t.scans), smooth: true, lineStyle: { width: 2, color: '#2D6BE6' }, areaStyle: { color: 'rgba(22,119,255,0.1)' } },
      { name: '发现数', type: 'line', data: trend.map(t => t.findings), smooth: true, lineStyle: { width: 2, color: '#FF3333' }, areaStyle: { color: 'rgba(245,34,45,0.1)' } },
    ],
    grid: { left: 60, right: 20, bottom: 50, top: 20 },
  }

  // TOP5 风险项目柱状图
  const barOption = {
    tooltip: { trigger: 'axis' },
    xAxis: { type: 'category', data: topRisk.map(p => p.name), axisLabel: { rotate: 20 } },
    yAxis: { type: 'value', max: 100 },
    series: [{
      type: 'bar',
      data: topRisk.map(p => ({
        value: p.score,
        itemStyle: { color: p.level === 'critical' ? '#FF3333' : p.level === 'high' ? '#FF8000' : '#FF8000' },
      })),
      barWidth: '40%',
      label: { show: true, position: 'top', formatter: (p) => p.value },
    }],
    grid: { left: 50, right: 20, bottom: 50, top: 20 },
  }

  return (
    <Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3 }}>
        <Typography variant="h5" sx={{ fontWeight: 600 }}>企业仪表盘</Typography>
        <Button variant="outlined" startIcon={<DownloadIcon />} onClick={handleExport}>
          导出 CSV
        </Button>
      </Box>

      {/* KPI 卡片 */}
      <Grid container spacing={2} sx={{ mb: 3 }}>
        {kpiCards.map((k, i) => (
          <Grid item xs={6} sm={4} md={2} key={i}>
            <Card sx={{ textAlign: 'center', py: 2 }}>
              <Box sx={{ color: k.color, mb: 0.5 }}>{k.icon}</Box>
              <Typography variant="h5" sx={{ fontWeight: 700, color: k.color }}>
                {k.value}{k.suffix || ''}
              </Typography>
              <Typography variant="caption" color="text.secondary">{k.label}</Typography>
            </Card>
          </Grid>
        ))}
      </Grid>

      <Grid container spacing={2}>
        {/* 风险分布 */}
        <Grid item xs={12} md={4}>
          <Card>
            <CardContent>
              <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 1 }}>风险分布</Typography>
              <QaxdChart echarts={echarts} option={pieOption} style={{ height: 280 }} />
            </CardContent>
          </Card>
        </Grid>

        {/* 趋势 */}
        <Grid item xs={12} md={8}>
          <Card>
            <CardContent>
              <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 1 }}>过去 7 天趋势</Typography>
              <QaxdChart echarts={echarts} option={lineOption} style={{ height: 280 }} />
            </CardContent>
          </Card>
        </Grid>

        {/* TOP5 高风险项目 */}
        <Grid item xs={12} md={6}>
          <Card>
            <CardContent>
              <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 1 }}>TOP 5 高风险项目</Typography>
              {topRisk.length === 0 ? (
                <Typography color="text.secondary" sx={{ py: 4, textAlign: 'center' }}>暂无项目数据</Typography>
              ) : (
                <QaxdChart echarts={echarts} option={barOption} style={{ height: 280 }} />
              )}
            </CardContent>
          </Card>
        </Grid>

        {/* 项目列表 */}
        <Grid item xs={12} md={6}>
          <Card>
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
                        <Typography variant="body2" sx={{ fontWeight: 600, color: severityColor[p.level] || '#999999' }}>
                          {p.score}/100
                        </Typography>
                        <Chip label={p.level} size="small" sx={{ bgcolor: severityColor[p.level] || '#999999', color: '#fff', fontSize: 11 }} />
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
      </Grid>
    </Box>
  )
}
