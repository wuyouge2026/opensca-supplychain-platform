import React, { useState, useMemo } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import Grid from '@mui/material/Grid'
import Divider from '@mui/material/Divider'
import Tabs from '@mui/material/Tabs'
import Tab from '@mui/material/Tab'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import Paper from '@mui/material/Paper'
import Timeline from '@mui/lab/Timeline'
import TimelineItem from '@mui/lab/TimelineItem'
import TimelineSeparator from '@mui/lab/TimelineSeparator'
import TimelineConnector from '@mui/lab/TimelineConnector'
import TimelineContent from '@mui/lab/TimelineContent'
import TimelineDot from '@mui/lab/TimelineDot'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import DownloadIcon from '@mui/icons-material/Download'
import AiSuggestionBadge from '../components/AiSuggestionBadge'
import { RISK_COLORS, formatDateTime } from '../utils'

const mockFinding = {
  id: 'CVE-2024-1234', title: 'Apache Log4j 远程代码执行漏洞', severity: 'critical', cvss: 9.8,
  component: 'log4j-core', version: '2.14.1', project: 'spring-boot-app', status: 'remediating',
  description: 'Apache Log4j 存在远程代码执行漏洞，攻击者可利用 JNDI 注入执行任意代码。',
  recommendation: '升级到 Log4j 2.17.0 或更高版本',
  affectedVersion: '<=2.14.1', fixedVersion: '2.17.0',
  timeline: [
    { action: '发现', user: 'OpenSCA扫描', timestamp: '2026-06-10T10:00:00' },
    { action: '确认', user: '张三', timestamp: '2026-06-10T14:30:00' },
    { action: '整改中', user: '李四', timestamp: '2026-06-11T09:00:00' },
    { action: '复测', user: '', timestamp: '' },
  ],
}

const mockImpactRecords = [
  { project: 'spring-boot-app', component: 'log4j-core', version: '2.14.1', severity: 'critical', path: 'spring-boot-app > log4j-core@2.14.1', fixVersion: '2.17.0' },
  { project: 'react-frontend', component: 'log4j-api', version: '2.14.1', severity: 'high', path: 'react-frontend > log4j-api@2.14.1', fixVersion: '2.17.0' },
  { project: 'node-api-service', component: 'log4j-core', version: '2.14.0', severity: 'critical', path: 'node-api-service > log4j-core@2.14.0', fixVersion: '2.17.0' },
  { project: 'python-ml-pipeline', component: 'log4j-slf4j', version: '2.14.1', severity: 'medium', path: 'python-ml-pipeline > log4j-slf4j@2.14.1', fixVersion: '2.17.0' },
]

const mockSummary = {
  affectedProjects: 4,
  affectedComponents: 3,
  maxSeverity: 'critical',
}

export default function RiskDetail() {
  const { riskId } = useParams()
  const navigate = useNavigate()
  const [tabValue, setTabValue] = useState(0)

  const f = mockFinding
  const rc = RISK_COLORS[f.severity] || {}

  const severityMap = { critical: '极危', high: '高危', medium: '中危', low: '低危', info: '信息' }
  const severityColor = { critical: '#F5222D', high: '#FA8C16', medium: '#1677FF', low: '#52C41A', info: '#8C8C8C' }

  const handleExportCsv = () => {
    const headers = ['项目名称', '组件名称', '组件版本', '严重性', '依赖路径', '修复版本']
    const rows = mockImpactRecords.map(r => [r.project, r.component, r.version, r.severity, r.path, r.fixVersion])
    const csv = [headers.join(','), ...rows.map(r => r.join(','))].join('\n')
    const blob = new Blob(['\uFEFF' + csv], { type: 'text/csv;charset=utf-8;' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `impact_${f.id}.csv`
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <Box>
      <Button startIcon={<ArrowBackIcon />} onClick={() => navigate('/risks')} sx={{ textTransform: 'none', mb: 2, color: 'text.secondary' }}>
        返回风险列表
      </Button>
      <Grid container spacing={2.5}>
        <Grid item xs={12} md={8}>
          {/* 基本信息卡片 */}
          <Card sx={{ borderRadius: 2, mb: 2.5 }}>
            <CardContent>
              <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', mb: 2 }}>
                <Box>
                  <Typography variant="h5" sx={{ fontWeight: 600, mb: 0.5 }}>{f.title}</Typography>
                  <Box sx={{ display: 'flex', gap: 1, alignItems: 'center', flexWrap: 'wrap' }}>
                    <Chip label={f.id} size="small" sx={{ bgcolor: '#E6F7FF', color: '#1677FF', fontSize: 12 }} />
                    <Chip label={f.severity === 'critical' ? '极危' : f.severity} size="small"
                      sx={{ bgcolor: rc.bg || '#FFF1F0', color: rc.text || '#CF1322', fontWeight: 600, fontSize: 12 }} />
                    <AiSuggestionBadge findingId={f.id} severity={f.severity} />
                    <Typography variant="caption" sx={{ color: 'text.secondary' }}>CVSS: {f.cvss}</Typography>
                  </Box>
                </Box>
                <Box sx={{ display: 'flex', gap: 1 }}>
                  <Button variant="contained" size="small" sx={{ textTransform: 'none', borderRadius: 6 }}>标记已修复</Button>
                  <Button variant="outlined" size="small" sx={{ textTransform: 'none', borderRadius: 6 }}>接受风险</Button>
                </Box>
              </Box>
              <Divider sx={{ my: 1.5 }} />
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 0.5 }}>描述</Typography>
              <Typography variant="body2" sx={{ color: 'text.secondary', mb: 2 }}>{f.description}</Typography>
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 0.5 }}>修复建议</Typography>
              <Typography variant="body2" sx={{ color: '#1677FF', mb: 2 }}>{f.recommendation}</Typography>
              <Grid container spacing={2}>
                <Grid item xs={6}><Typography variant="caption" sx={{ color: 'text.secondary' }}>受影响版本</Typography><Typography variant="body2" sx={{ fontWeight: 500 }}>{f.affectedVersion}</Typography></Grid>
                <Grid item xs={6}><Typography variant="caption" sx={{ color: 'text.secondary' }}>修复版本</Typography><Typography variant="body2" sx={{ fontWeight: 500, color: '#52C41A' }}>{f.fixedVersion}</Typography></Grid>
                <Grid item xs={6}><Typography variant="caption" sx={{ color: 'text.secondary' }}>组件</Typography><Typography variant="body2" sx={{ fontWeight: 500 }}>{f.component}@{f.version}</Typography></Grid>
                <Grid item xs={6}><Typography variant="caption" sx={{ color: 'text.secondary' }}>项目</Typography><Typography variant="body2" sx={{ fontWeight: 500 }}>{f.project}</Typography></Grid>
              </Grid>
            </CardContent>
          </Card>

          {/* Tabs: 详细 / 影响范围 / 修复记录 */}
          <Card sx={{ borderRadius: 2, mb: 2.5 }}>
            <Tabs value={tabValue} onChange={(_, v) => setTabValue(v)} sx={{ borderBottom: 1, borderColor: 'divider', px: 2, pt: 1 }}>
              <Tab label="详细" />
              <Tab label={
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5 }}>
                  影响范围
                  <Chip label={mockSummary.affectedProjects} size="small" sx={{ height: 18, minWidth: 18, fontSize: 10, bgcolor: '#F5222D', color: '#fff' }} />
                </Box>
              } />
              <Tab label="修复记录" />
            </Tabs>

            {/* Tab: 详细 */}
            {tabValue === 0 && (
              <CardContent>
                <Typography variant="body2" sx={{ whiteSpace: 'pre-wrap', color: 'text.secondary', lineHeight: 1.8 }}>
                  {f.description}
                </Typography>
              </CardContent>
            )}

            {/* Tab: 影响范围 */}
            {tabValue === 1 && (
              <Box sx={{ p: 2 }}>
                {/* 摘要 KPI */}
                <Box sx={{ display: 'flex', gap: 3, mb: 2, flexWrap: 'wrap' }}>
                  <Box>
                    <Typography variant="caption" sx={{ color: 'text.secondary' }}>受影响项目</Typography>
                    <Typography variant="h4" sx={{ fontWeight: 700, color: severityColor[mockSummary.maxSeverity] || '#F5222D' }}>
                      {mockSummary.affectedProjects}
                    </Typography>
                  </Box>
                  <Box>
                    <Typography variant="caption" sx={{ color: 'text.secondary' }}>受影响组件</Typography>
                    <Typography variant="h4" sx={{ fontWeight: 700, color: 'text.primary' }}>
                      {mockSummary.affectedComponents}
                    </Typography>
                  </Box>
                  <Box>
                    <Typography variant="caption" sx={{ color: 'text.secondary' }}>最高严重性</Typography>
                    <Chip label={severityMap[mockSummary.maxSeverity] || mockSummary.maxSeverity} size="small"
                      sx={{ mt: 0.5, bgcolor: `${severityColor[mockSummary.maxSeverity]}15`, color: severityColor[mockSummary.maxSeverity], fontWeight: 600 }} />
                  </Box>
                  <Box sx={{ ml: 'auto', alignSelf: 'flex-end' }}>
                    <Button size="small" startIcon={<DownloadIcon />} onClick={handleExportCsv}
                      sx={{ textTransform: 'none', borderRadius: 6 }}>
                      导出 CSV
                    </Button>
                  </Box>
                </Box>

                <TableContainer component={Paper} variant="outlined" sx={{ borderRadius: 1.5 }}>
                  <Table size="small">
                    <TableHead>
                      <TableRow>
                        <TableCell sx={{ fontWeight: 600, fontSize: 12 }}>项目名称</TableCell>
                        <TableCell sx={{ fontWeight: 600, fontSize: 12 }}>组件名称</TableCell>
                        <TableCell sx={{ fontWeight: 600, fontSize: 12 }}>组件版本</TableCell>
                        <TableCell sx={{ fontWeight: 600, fontSize: 12 }}>严重性</TableCell>
                        <TableCell sx={{ fontWeight: 600, fontSize: 12 }}>依赖路径</TableCell>
                        <TableCell sx={{ fontWeight: 600, fontSize: 12 }}>修复版本</TableCell>
                      </TableRow>
                    </TableHead>
                    <TableBody>
                      {mockImpactRecords.map((row, i) => (
                        <TableRow key={i} hover>
                          <TableCell sx={{ fontSize: 13 }}>{row.project}</TableCell>
                          <TableCell sx={{ fontSize: 13 }}>{row.component}</TableCell>
                          <TableCell sx={{ fontSize: 13 }}>{row.version}</TableCell>
                          <TableCell>
                            <Chip label={severityMap[row.severity] || row.severity} size="small"
                              sx={{ fontSize: 11, bgcolor: `${severityColor[row.severity]}15`, color: severityColor[row.severity], fontWeight: 500 }} />
                          </TableCell>
                          <TableCell sx={{ fontSize: 12, fontFamily: 'monospace' }}>{row.path}</TableCell>
                          <TableCell sx={{ fontSize: 13, color: '#52C41A', fontWeight: 500 }}>{row.fixVersion}</TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </TableContainer>
              </Box>
            )}

            {/* Tab: 修复记录 */}
            {tabValue === 2 && (
              <CardContent>
                <Typography variant="body2" sx={{ color: 'text.secondary', fontStyle: 'italic' }}>
                  暂无修复记录
                </Typography>
              </CardContent>
            )}
          </Card>
        </Grid>

        <Grid item xs={12} md={4}>
          <Card sx={{ borderRadius: 2, mb: 2.5 }}>
            <CardContent>
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 2 }}>生命周期</Typography>
              <Timeline sx={{ p: 0, m: 0 }}>
                {f.timeline.map((event, i) => (
                  <TimelineItem key={i} sx={{ '&::before': { display: 'none' } }}>
                    <TimelineSeparator>
                      <TimelineDot sx={{ bgcolor: event.timestamp ? '#1677FF' : '#D9D9D9', m: 0 }} />
                      {i < f.timeline.length - 1 && <TimelineConnector />}
                    </TimelineSeparator>
                    <TimelineContent sx={{ py: 0, px: 2, mb: 1.5 }}>
                      <Typography variant="body2" sx={{ fontWeight: 500 }}>{event.action}</Typography>
                      <Typography variant="caption" sx={{ color: 'text.secondary' }}>{event.user}{event.timestamp ? ' | ' + formatDateTime(event.timestamp) : ''}</Typography>
                    </TimelineContent>
                  </TimelineItem>
                ))}
              </Timeline>
            </CardContent>
          </Card>
        </Grid>
      </Grid>
    </Box>
  )
}
