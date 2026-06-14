import React from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import Grid from '@mui/material/Grid'
import LinearProgress from '@mui/material/LinearProgress'
import ReactEChartsCore from 'echarts-for-react/lib/core'
import * as echarts from 'echarts/core'
import { PieChart, BarChart } from 'echarts/charts'
import { GridComponent, TooltipComponent, LegendComponent } from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'

echarts.use([PieChart, BarChart, GridComponent, TooltipComponent, LegendComponent, CanvasRenderer])

const mockResult = {
  scanId: 'SCAN-001', project: 'spring-boot-app', score: 72, level: 'medium',
  components: 156, findings: 23, trivy: 15, semgrep: 8,
}

const severityPieOption = {
  tooltip: { trigger: 'item' },
  series: [{ type: 'pie', radius: ['50%', '70%'], data: [
    { value: 3, name: '极危', itemStyle: { color: '#A8071A' } },
    { value: 8, name: '高危', itemStyle: { color: '#CF1322' } },
    { value: 7, name: '中危', itemStyle: { color: '#FA8C16' } },
    { value: 5, name: '低危', itemStyle: { color: '#52C41A' } },
  ]}],
}

const engineBarOption = {
  tooltip: { trigger: 'axis' }, grid: { top: 10, right: 20, bottom: 20, left: 40 },
  xAxis: { type: 'category', data: ['Trivy', 'Semgrep', 'DepReach', 'OSV'], axisLabel: { fontSize: 11 } },
  yAxis: { type: 'value', axisLabel: { fontSize: 11 } },
  series: [{ type: 'bar', barWidth: 20, data: [
    { value: 15, itemStyle: { color: '#1677FF' } },
    { value: 8, itemStyle: { color: '#722ED1' } },
    { value: 3, itemStyle: { color: '#13C2C2' } },
    { value: 2, itemStyle: { color: '#52C41A' } },
  ]}],
}

export default function ScanResult() {
  const { scanId } = useParams()
  const navigate = useNavigate()
  const r = mockResult
  return (
    <Box>
      <Button startIcon={<ArrowBackIcon />} onClick={() => navigate('/scans/' + scanId)} sx={{ textTransform: 'none', mb: 2, color: 'text.secondary' }}>返回扫描详情</Button>
      <Card sx={{ borderRadius: 2, mb: 2.5 }}>
        <CardContent>
          <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 2 }}>
            <Typography variant="h5" sx={{ fontWeight: 600 }}>{r.project} 扫描结果</Typography>
            <Box sx={{ display: 'flex', gap: 1 }}>
              <Button variant="contained" size="small" sx={{ textTransform: 'none', borderRadius: 6 }}>下载报告</Button>
              <Button variant="outlined" size="small" sx={{ textTransform: 'none', borderRadius: 6 }}>查看 SBOM</Button>
            </Box>
          </Box>
          <Grid container spacing={2}>
            <Grid item xs={3}><Typography variant="caption" sx={{ color: 'text.secondary' }}>综合评分</Typography><Typography variant="h4" sx={{ fontWeight: 700, color: r.score < 60 ? '#F5222D' : r.score < 80 ? '#FA8C16' : '#52C41A' }}>{r.score}</Typography></Grid>
            <Grid item xs={3}><Typography variant="caption" sx={{ color: 'text.secondary' }}>组件数</Typography><Typography variant="h4" sx={{ fontWeight: 700, color: '#1677FF' }}>{r.components}</Typography></Grid>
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
            </CardContent>
          </Card>
        </Grid>
      </Grid>
    </Box>
  )
}
