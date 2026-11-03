import React, { useState, useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import ReactEChartsCore from 'echarts-for-react/lib/core'
import * as echarts from 'echarts/core'
import { PieChart, LineChart, BarChart, RadarChart, ScatterChart, GraphChart } from 'echarts/charts'
import {
  GridComponent,
  TooltipComponent,
  TitleComponent,
  LegendComponent,
  CalendarComponent,
  VisualMapComponent,
} from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'
import { checkBackendStatus } from '../api/client'
import { getNavStats } from '../utils/navTelemetry'
import request from '../sdk/request'
import { BACKEND_ENGINES } from '../constants/toolInventory'
import Grid from '@mui/material/Grid'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Typography from '@mui/material/Typography'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import LinearProgress from '@mui/material/LinearProgress'
import SecurityIcon from '@mui/icons-material/Security'
import WarningAmberIcon from '@mui/icons-material/WarningAmber'
import CheckCircleIcon from '@mui/icons-material/CheckCircle'
import ErrorIcon from '@mui/icons-material/Error'
import TrendingUpIcon from '@mui/icons-material/TrendingUp'
import CloudUploadIcon from '@mui/icons-material/CloudUpload'
import AssessmentIcon from '@mui/icons-material/Assessment'
import PeopleIcon from '@mui/icons-material/People'
import GppGoodIcon from '@mui/icons-material/GppGood'
import ArrowForwardIcon from '@mui/icons-material/ArrowForward'
import ArrowDropUpIcon from '@mui/icons-material/ArrowDropUp'
import ArrowDropDownIcon from '@mui/icons-material/ArrowDropDown'
import InsightsIcon from '@mui/icons-material/Insights'
import FolderOpenIcon from '@mui/icons-material/FolderOpen'
import { severityLabel, severityColor, COLORS, RISK_COLORS } from '../utils'

echarts.use([PieChart, LineChart, BarChart, RadarChart, ScatterChart, GraphChart, GridComponent, TooltipComponent, TitleComponent, LegendComponent, CalendarComponent, VisualMapComponent, CanvasRenderer])

echarts.use([PieChart, LineChart, BarChart, GridComponent, TooltipComponent, TitleComponent, LegendComponent, CanvasRenderer])

const kpiData = [
  { label: '项目总数', value: '12', change: '+2', changeUp: true, color: '#1677FF', icon: <FolderOpenIcon /> },
  { label: '今日扫描', value: '8', change: '+3', changeUp: true, color: '#52C41A', icon: <CloudUploadIcon /> },
  { label: '极危风险', value: '3', change: '-1', changeUp: false, color: '#F5222D', icon: <WarningAmberIcon /> },
  { label: '平均评分', value: '66.3', change: '+5.2', changeUp: true, color: '#FA8C16', icon: <TrendingUpIcon /> },
  { label: '合规率', value: '92%', change: '+2%', changeUp: true, color: '#13C2C2', icon: <GppGoodIcon /> },
  { label: '资产总数', value: '3,456', change: '+89', changeUp: true, color: '#722ED1', icon: <InsightsIcon /> },
]

const topCriticalComponents = [
  { name: 'lodash', version: '4.17.20', vulns: 5, critical: 2, score: 92, risk: 'critical' },
  { name: 'axios', version: '0.21.1', vulns: 4, critical: 1, score: 85, risk: 'high' },
  { name: 'jackson-databind', version: '2.12.3', vulns: 6, critical: 3, score: 78, risk: 'high' },
  { name: 'spring-core', version: '5.3.10', vulns: 3, critical: 1, score: 72, risk: 'medium' },
  { name: 'openssl', version: '1.1.1k', vulns: 4, critical: 2, score: 92, risk: 'critical' },
]

const recentScans = [
  { name: 'spring-boot-app', time: '2026-06-13 14:30', score: 72, level: 'medium' },
  { name: 'react-frontend', time: '2026-06-13 13:20', score: 85, level: 'low' },
  { name: 'node-api-service', time: '2026-06-13 11:45', score: 45, level: 'critical' },
]

// ECharts option generators
const getRiskDonutOption = () => ({
  tooltip: { trigger: 'item' },
  legend: { bottom: '0%' },
  series: [
    {
      type: 'pie',
      radius: ['45%', '70%'],
      avoidLabelOverlap: false,
      itemStyle: { borderRadius: 6, borderColor: '#fff', borderWidth: 2 },
      label: { show: false },
      emphasis: { label: { show: true, fontSize: 14, fontWeight: 'bold' } },
      data: [
        { value: 15, name: '极危', itemStyle: { color: '#dc2626' } },
        { value: 25, name: '高危', itemStyle: { color: '#f97316' } },
        { value: 35, name: '中危', itemStyle: { color: '#eab308' } },
        { value: 25, name: '低危', itemStyle: { color: '#22c55e' } },
      ],
    },
  ],
})

const getRiskTrendOption = () => ({
  tooltip: { trigger: 'axis' },
  xAxis: { type: 'category', data: ['06/07', '06/08', '06/09', '06/10', '06/11', '06/12', '06/13'], axisLabel: { fontSize: 11 } },
  yAxis: { type: 'value', min: 0 },
  grid: { top: 20, right: 20, bottom: 30, left: 40 },
  series: [
    {
      name: '新增风险',
      type: 'line',
      smooth: true,
      data: [12, 18, 8, 25, 15, 20, 10],
      lineStyle: { color: '#2563eb', width: 2 },
      areaStyle: { color: 'rgba(37, 99, 235, 0.1)' },
      itemStyle: { color: '#2563eb' },
    },
  ],
})

const getProjectRiskOption = () => ({
  tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
  grid: { top: 10, right: 20, bottom: 30, left: 100 },
  xAxis: { type: 'value', min: 0, max: 100, axisLabel: { fontSize: 11 } },
  yAxis: { type: 'category', data: ['node-api', 'spring-boot', 'python-ml', 'react-frontend', 'go-micro', 'vue-admin'], axisLabel: { fontSize: 11 } },
  series: [
    {
      type: 'bar',
      data: [
        { value: 45, itemStyle: { color: '#dc2626' } },
        { value: 72, itemStyle: { color: '#f97316' } },
        { value: 78, itemStyle: { color: '#eab308' } },
        { value: 85, itemStyle: { color: '#22c55e' } },
        { value: 95, itemStyle: { color: '#22c55e' } },
        { value: 88, itemStyle: { color: '#22c55e' } },
      ],
      barWidth: 16,
      label: { show: true, position: 'right', fontSize: 11, fontWeight: 500 },
    },
  ],
})

const getEcosystemOption = () => ({
  tooltip: { trigger: 'item', formatter: '{b}: {c} ({d}%)' },
  legend: { bottom: '0%' },
  series: [
    {
      type: 'pie',
      radius: ['0%', '65%'],
      label: { show: true, formatter: '{b}\n{d}%', fontSize: 11 },
      emphasis: { scale: true },
      data: [
        { value: 142, name: 'npm', itemStyle: { color: '#cb3837' } },
        { value: 98, name: 'Python', itemStyle: { color: '#3776AB' } },
        { value: 76, name: 'Go', itemStyle: { color: '#00ADD8' } },
        { value: 124, name: 'Java', itemStyle: { color: '#ED8B00' } },
        { value: 45, name: 'Rust', itemStyle: { color: '#DEA584' } },
        { value: 32, name: '其他', itemStyle: { color: '#94a3b8' } },
      ],
    },
  ],
})

const getLicenseOption = () => ({
  tooltip: { trigger: 'item', formatter: '{b}: {c} ({d}%)' },
  legend: { bottom: '0%' },
  series: [
    {
      type: 'pie',
      radius: ['0%', '60%'],
      label: { show: true, formatter: '{b}\n{d}%', fontSize: 10 },
      data: [
        { value: 45, name: 'MIT', itemStyle: { color: '#22c55e' } },
        { value: 25, name: 'Apache 2.0', itemStyle: { color: '#1677FF' } },
        { value: 15, name: 'GPL', itemStyle: { color: '#FA8C16' } },
        { value: 10, name: 'BSD', itemStyle: { color: '#13C2C2' } },
        { value: 5, name: '未识别', itemStyle: { color: '#F5222D' } },
      ],
    },
  ],
})

// ---- NEW Charts for 10+ Dashboard ---- //

const getSbomGrowthOption = () => ({
  tooltip: { trigger: 'axis' },
  xAxis: { type: 'category', data: ['01月', '02月', '03月', '04月', '05月', '06月'], axisLabel: { fontSize: 11 } },
  yAxis: { type: 'value', min: 0 },
  grid: { top: 20, right: 20, bottom: 25, left: 40 },
  series: [{
    type: 'line', smooth: true,
    data: [12, 19, 25, 35, 42, 48],
    lineStyle: { color: '#13C2C2', width: 2 },
    areaStyle: { color: 'rgba(19,194,194,0.1)' },
    itemStyle: { color: '#13C2C2' },
  }],
})

// 引擎显示名映射（key 对应 toolInventory.js 的 BACKEND_ENGINES）
const ENGINE_LABELS = {
  opensca: 'OpenSCA',
  trivy: 'Trivy',
  semgrep: 'Semgrep',
  depreach: 'DepReach',
  osvscanner: 'OSV',
  jelly: 'Jelly',
  guarddog: 'GuardDog',
  ai_malicious: 'AI 恶意包',
}

// 与 BACKEND_ENGINES 顺序一致的演示值（真实成功率数据暂未接入后端统计接口）
const ENGINE_SUCCESS_RATES = [98, 95, 88, 92, 96, 85, 90, 93]

const getScanSuccessOption = () => ({
  tooltip: { trigger: 'axis' },
  radar: {
    indicator: BACKEND_ENGINES.map((key) => ({ name: ENGINE_LABELS[key] || key, max: 100 })),
    axisName: { fontSize: 10 },
  },
  series: [{
    type: 'radar', data: [{ value: ENGINE_SUCCESS_RATES, name: '扫描成功率' }],
    areaStyle: { color: 'rgba(22,119,255,0.2)' },
    lineStyle: { color: '#1677FF', width: 2 },
    itemStyle: { color: '#1677FF' },
  }],
})

const getCompliancePassOption = () => ({
  tooltip: { trigger: 'item' },
  series: [{
    type: 'pie', radius: ['55%', '75%'],
    avoidLabelOverlap: false,
    label: { show: false },
    data: [
      { value: 50, name: '符合', itemStyle: { color: '#52C41A' } },
      { value: 17, name: '部分符合', itemStyle: { color: '#FA8C16' } },
      { value: 17, name: '不符合', itemStyle: { color: '#F5222D' } },
      { value: 16, name: '未覆盖', itemStyle: { color: '#D9D9D9' } },
    ],
  }],
})

const getRiskHeatmapOption = () => {
  const projects = ['spring-boot', 'react-frontend', 'node-api', 'python-ml', 'go-micro']
  const categories = ['极危', '高危', '中危', '低危']
  const data = []
  for (let i = 0; i < projects.length; i++) {
    for (let j = 0; j < categories.length; j++) {
      data.push([j, i, Math.floor(Math.random() * 15) + 1])
    }
  }
  return {
    tooltip: { position: 'top' },
    grid: { top: 10, right: 40, bottom: 30, left: 90 },
    xAxis: { type: 'category', data: categories, axisLabel: { fontSize: 11 } },
    yAxis: { type: 'category', data: projects, axisLabel: { fontSize: 11 } },
    visualMap: { min: 0, max: 15, calculable: true, orient: 'horizontal', left: 'center', bottom: 0,
      inRange: { color: ['#F6FFED', '#B7EB8F', '#FFD591', '#FFA39E', '#CF1322'] } },
    series: [{ type: 'scatter', data, symbolSize: function(val) { return val[2] * 6; }, itemStyle: { borderWidth: 1, borderColor: '#fff' } }],
  }
}

const getSupplierRiskOption = () => ({
  tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
  grid: { top: 10, right: 20, bottom: 25, left: 120 },
  xAxis: { type: 'value', min: 0, max: 100, axisLabel: { fontSize: 11 } },
  yAxis: { type: 'category', data: ['Unknown Mirror', 'npm Registry', 'Maven Central', 'PyPI', 'GitHub Packages', 'Apache Foundation'], axisLabel: { fontSize: 11 } },
  series: [{
    type: 'bar', barWidth: 14,
    data: [
      { value: 25, itemStyle: { color: '#F5222D' } },
      { value: 45, itemStyle: { color: '#FA8C16' } },
      { value: 55, itemStyle: { color: '#FA8C16' } },
      { value: 65, itemStyle: { color: '#1677FF' } },
      { value: 78, itemStyle: { color: '#52C41A' } },
      { value: 85, itemStyle: { color: '#52C41A' } },
    ],
    label: { show: true, position: 'right', fontSize: 11, fontWeight: 500 },
  }],
})

const getTopVulnOption = () => ({
  tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
  grid: { top: 10, right: 20, bottom: 25, left: 90 },
  xAxis: { type: 'value', axisLabel: { fontSize: 11 } },
  yAxis: { type: 'category', data: ['log4j-core', 'jackson-db', 'lodash', 'openssl', 'axios'], axisLabel: { fontSize: 11 } },
  series: [{
    type: 'bar', barWidth: 14,
    data: [
      { value: 8, itemStyle: { color: '#F5222D' } },
      { value: 6, itemStyle: { color: '#FA8C16' } },
      { value: 5, itemStyle: { color: '#FA8C16' } },
      { value: 4, itemStyle: { color: '#1677FF' } },
      { value: 4, itemStyle: { color: '#1677FF' } },
    ],
    label: { show: true, position: 'right', fontSize: 11 },
  }],
})

export default function Dashboard() {
  const navigate = useNavigate()
  const [backendOnline, setBackendOnline] = useState(null)
  const [kpiData, setKpiData] = useState([
    { label: '项目总数', value: '-', change: '', changeUp: true, color: '#1677FF', icon: <FolderOpenIcon /> },
    { label: '今日扫描', value: '-', change: '', changeUp: true, color: '#52C41A', icon: <CloudUploadIcon /> },
    { label: '极危风险', value: '-', change: '', changeUp: true, color: '#F5222D', icon: <WarningAmberIcon /> },
    { label: '平均评分', value: '-', change: '', changeUp: true, color: '#FA8C16', icon: <TrendingUpIcon /> },
    { label: '合规率', value: '-', change: '', changeUp: true, color: '#13C2C2', icon: <GppGoodIcon /> },
    { label: '资产总数', value: '-', change: '', changeUp: true, color: '#722ED1', icon: <InsightsIcon /> },
  ])

  useEffect(() => {
    checkBackendStatus().then(status => {
      setBackendOnline(status.online)
    }).catch(() => {
      setBackendOnline(false)
    })

    // Fetch real data from SpringBoot APIs
    Promise.all([
      request.get('/projects').catch(() => ({ data: [] })),
      request.get('/scans').catch(() => ({ data: [] })),
      request.get('/findings').catch(() => ({ data: [] })),
    ]).then(([projectsRes, scansRes, findingsRes]) => {
      const projects = Array.isArray(projectsRes.data) ? projectsRes.data : []
      const scans = Array.isArray(scansRes.data) ? scansRes.data : []
      const findings = Array.isArray(findingsRes.data) ? findingsRes.data : []

      const scores = scans
        .map(s => s.summary?.overall_score ?? s.summary?.overallScore)
        .filter(s => s !== undefined && s !== null)
      const avgScore = scores.length > 0 ? (scores.reduce((a, b) => a + b, 0) / scores.length).toFixed(1) : '-'

      const critical = findings.filter(f => f.severity === 'critical' || f.severity === '极危').length
      const totalAssets = projects.reduce((s, p) => s + (p.total_assets || p.components || 0), 0)

      setKpiData([
        { label: '项目总数', value: String(projects.length), change: '', changeUp: true, color: '#1677FF', icon: <FolderOpenIcon /> },
        { label: '今日扫描', value: String(scans.length), change: '', changeUp: true, color: '#52C41A', icon: <CloudUploadIcon /> },
        { label: '极危风险', value: String(critical), change: '', changeUp: true, color: '#F5222D', icon: <WarningAmberIcon /> },
        { label: '平均评分', value: String(avgScore), change: '', changeUp: true, color: '#FA8C16', icon: <TrendingUpIcon /> },
        { label: '合规率', value: '-', change: '', changeUp: true, color: '#13C2C2', icon: <GppGoodIcon /> },
        { label: '资产总数', value: String(totalAssets), change: '', changeUp: true, color: '#722ED1', icon: <InsightsIcon /> },
      ])
    })
  }, [])

  const navStats = getNavStats(10)

  const quickLinks = [
    { label: '发起扫描', path: '/scans', icon: <CloudUploadIcon color="primary" />, note: '上传制品或仓库扫描' },
    { label: '风险中心', path: '/risks', icon: <WarningAmberIcon color="error" />, note: '查看与处置风险发现' },
    { label: '报告中心', path: '/reports', icon: <AssessmentIcon color="primary" />, note: '综合/整体/技术报告' },
    { label: '客户中心', path: '/customers', icon: <PeopleIcon color="primary" />, note: '客户与软件管理' },
  ]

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
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3 }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
          <Typography variant="h5" sx={{ fontWeight: 600 }}>
            仪表板
          </Typography>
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
        </Box>
        <Typography variant="body2" sx={{ color: 'text.secondary' }}>
          v3.0.0 | 供应链安全评估引擎
        </Typography>
      </Box>

      {/* KPI Cards - 6 cards */}
      <Grid container spacing={2} sx={{ mb: 3 }}>
        {kpiData.map((kpi, i) => (
          <Grid item xs={6} sm={4} md={2} key={i}>
            <Card
              sx={{
                borderRadius: 2,
                cursor: 'pointer',
                transition: 'all 0.2s',
                '&:hover': { transform: 'translateY(-2px)', boxShadow: 3 },
              }}
              onClick={() => kpi.label === '极危风险' ? navigate('/findings') : null}
            >
              <CardContent sx={{ textAlign: 'center', py: 2.5 }}>
                <Box sx={{ color: kpi.color, mb: 0.5, '& .MuiSvgIcon-root': { fontSize: 24 } }}>
                  {kpi.icon}
                </Box>
                <Typography variant="body2" sx={{ color: 'text.secondary', mb: 0.3, fontSize: 12 }}>
                  {kpi.label}
                </Typography>
                <Typography variant="h5" sx={{ fontWeight: 700, color: kpi.color }}>
                  {kpi.value}
                </Typography>
                <Box
                  sx={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    mt: 0.3,
                    color: kpi.changeUp ? '#22c55e' : '#dc2626',
                    fontSize: 11,
                    fontWeight: 500,
                  }}
                >
                  {kpi.changeUp ? <ArrowDropUpIcon fontSize="inherit" /> : <ArrowDropDownIcon fontSize="inherit" />}
                  {kpi.change}
                </Box>
              </CardContent>
            </Card>
          </Grid>
        ))}
      </Grid>

      {/* 2x2 ECharts Grid - Core Charts */}
      <Grid container spacing={2} sx={{ mb: 3 }}>
        <Grid item xs={12} md={6}>
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 1 }}>风险等级分布</Typography>
              <ReactEChartsCore echarts={echarts} option={getRiskDonutOption()} style={{ height: 260 }} />
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} md={6}>
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 1 }}>风险趋势（近 7 天）</Typography>
              <ReactEChartsCore echarts={echarts} option={getRiskTrendOption()} style={{ height: 260 }} />
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} md={6}>
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 1 }}>项目风险排行</Typography>
              <ReactEChartsCore echarts={echarts} option={getProjectRiskOption()} style={{ height: 260 }} />
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} md={6}>
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 1 }}>组件生态分布</Typography>
              <ReactEChartsCore echarts={echarts} option={getEcosystemOption()} style={{ height: 260 }} />
            </CardContent>
          </Card>
        </Grid>
      </Grid>

      {/* 3x2 ECharts Grid - Extended Charts (10+ total) */}
      <Grid container spacing={2} sx={{ mb: 3 }}>
        <Grid item xs={12} md={4}>
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1 }}>SBOM 增长趋势</Typography>
              <ReactEChartsCore echarts={echarts} option={getSbomGrowthOption()} style={{ height: 220 }} />
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} md={4}>
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1 }}>扫描成功率（引擎维度）</Typography>
              <ReactEChartsCore echarts={echarts} option={getScanSuccessOption()} style={{ height: 220 }} />
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} md={4}>
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1 }}>合规通过率</Typography>
              <ReactEChartsCore echarts={echarts} option={getCompliancePassOption()} style={{ height: 220 }} />
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} md={6}>
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1 }}>风险热力图（项目×等级）</Typography>
              <ReactEChartsCore echarts={echarts} option={getRiskHeatmapOption()} style={{ height: 240 }} />
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} md={6}>
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1 }}>供应商安全评分排行</Typography>
              <ReactEChartsCore echarts={echarts} option={getSupplierRiskOption()} style={{ height: 240 }} />
            </CardContent>
          </Card>
        </Grid>
      </Grid>

      {/* Bottom 3-column layout */}
      <Grid container spacing={2}>
        {/* Top Vulnerable Components */}
        <Grid item xs={12} md={4}>
          <Card sx={{ borderRadius: 2, height: '100%' }}>
            <CardContent>
              <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 1 }}>
                <Typography variant="subtitle1" sx={{ fontWeight: 600 }}>Top 漏洞组件</Typography>
                <Chip label="漏洞数" size="small" variant="outlined" sx={{ fontSize: 10 }} />
              </Box>
              <ReactEChartsCore echarts={echarts} option={getTopVulnOption()} style={{ height: 200 }} />
            </CardContent>
          </Card>
        </Grid>

        {/* License Compliance Overview */}
        <Grid item xs={12} md={4}>
          <Card sx={{ borderRadius: 2, height: '100%' }}>
            <CardContent>
              <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 1 }}>许可证合规概览</Typography>
              <ReactEChartsCore echarts={echarts} option={getLicenseOption()} style={{ height: 220 }} />
            </CardContent>
          </Card>
        </Grid>

        {/* Recent Scans */}
        <Grid item xs={12} md={4}>
          <Card sx={{ borderRadius: 2, height: '100%' }}>
            <CardContent>
              <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2 }}>
                <Typography variant="subtitle1" sx={{ fontWeight: 600 }}>最近扫描</Typography>
                <Button size="small" onClick={() => navigate('/scans/history')} endIcon={<ArrowForwardIcon />} sx={{ textTransform: 'none' }}>
                  查看全部
                </Button>
              </Box>
              {recentScans.map((item, i) => {
                const rc = RISK_COLORS[item.level] || {}
                return (
                  <Box key={i} sx={{
                    display: 'flex', justifyContent: 'space-between', alignItems: 'center', py: 1.2,
                    borderBottom: i < recentScans.length - 1 ? '1px solid' : 'none',
                    borderColor: 'divider', cursor: 'pointer',
                    '&:hover': { bgcolor: '#F5F5F5', mx: -1, px: 1, borderRadius: 1 },
                  }} onClick={() => navigate(`/scans/${item.name}`)}>
                    <Box>
                      <Typography variant="body2" sx={{ fontWeight: 500 }}>{item.name}</Typography>
                      <Typography variant="caption" sx={{ color: 'text.secondary' }}>{item.time}</Typography>
                    </Box>
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                      <Typography variant="body2" sx={{ fontWeight: 600, color: rc.text }}>{item.score}</Typography>
                      <Chip label={severityLabel[item.level]} size="small" sx={{ bgcolor: rc.bg, color: rc.text, fontSize: 11, fontWeight: 500 }} />
                    </Box>
                  </Box>
                )
              })}
              {/* Compliance rate mini-bar */}
              <Box sx={{ mt: 2, pt: 2, borderTop: '1px solid', borderColor: 'divider' }}>
                <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 0.5 }}>
                  <Typography variant="caption" sx={{ color: 'text.secondary' }}>整体合规率</Typography>
                  <Typography variant="caption" sx={{ fontWeight: 600, color: '#52C41A' }}>82%</Typography>
                </Box>
                <LinearProgress variant="determinate" value={82} sx={{ height: 6, borderRadius: 3, bgcolor: '#F5F5F5', '& .MuiLinearProgress-bar': { bgcolor: '#52C41A' } }} />
              </Box>
            </CardContent>
          </Card>
        </Grid>
      </Grid>
    </Box>
  )
}
