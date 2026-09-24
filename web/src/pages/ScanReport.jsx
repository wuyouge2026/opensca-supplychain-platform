import React, { useState } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import Grid from '@mui/material/Grid'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import CardHeader from '@mui/material/CardHeader'
import Typography from '@mui/material/Typography'
import Box from '@mui/material/Box'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import Chip from '@mui/material/Chip'
import Tabs from '@mui/material/Tabs'
import Tab from '@mui/material/Tab'
import Button from '@mui/material/Button'
import Alert from '@mui/material/Alert'
import Divider from '@mui/material/Divider'
import IconButton from '@mui/material/IconButton'
import Tooltip from '@mui/material/Tooltip'
import LinearProgress from '@mui/material/LinearProgress'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import DownloadIcon from '@mui/icons-material/Download'
import WarningAmberIcon from '@mui/icons-material/WarningAmber'
import { fetchReports, getReportDownloadUrl, downloadWithAuth } from '../api/client'
import CheckCircleIcon from '@mui/icons-material/CheckCircle'
import ErrorIcon from '@mui/icons-material/Error'
import {
  severityLabel, severityColor, severityBg, formatScore,
  getLevelFromScore, ruleCategoryLabel, ruleCategoryColor,
  scanStatusLabel, scanStatusColor
} from '../utils'

// Mock scan report data
const mockReport = {
  scan_id: 'a1b2c3d4e5f6',
  status: 'completed',
  project_name: 'spring-boot-app',
  scan_time: '2026-06-13T14:30:00',
  overall_score: 72.5,
  overall_level: 'medium',
  total_components: 42,
  total_findings: 15,
  engine_version: '3.0.0',
  dimension_scores: {
    vulnerability_density: 65,
    exploit_difficulty: 70,
    malicious_risk: 85,
    license_risk: 60,
    source_risk: 75,
    version_policy: 80,
  },
  findings: [
    { id: 'F001', severity: 'critical', type: 'vulnerability', component: 'log4j-core', version: '2.14.1', cve: 'CVE-2021-44228', description: 'Apache Log4j2 JNDI 远程代码执行漏洞', recommendation: '升级到 log4j-core 2.17.0 或更高版本' },
    { id: 'F002', severity: 'high', type: 'malicious', component: 'event-stream', version: '3.3.6', cve: null, description: '已知恶意包，存在数据窃取行为', recommendation: '移除该依赖，替换为安全替代包' },
    { id: 'F003', severity: 'high', type: 'vulnerability', component: 'jackson-databind', version: '2.9.8', cve: 'CVE-2020-25649', description: 'Jackson XML 外部实体注入漏洞', recommendation: '升级到 jackson-databind 2.11.0 或更高版本' },
    { id: 'F004', severity: 'medium', type: 'license', component: 'gson', version: '2.8.5', cve: null, description: 'Apache-2.0 许可证合规', recommendation: '许可证合规，无需操作' },
    { id: 'F005', severity: 'low', type: 'version_policy', component: 'react', version: '^18.0.0', cve: null, description: '未固定版本范围 ^18.0.0', recommendation: '建议锁定到具体版本号' },
    { id: 'F006', severity: 'medium', type: 'vulnerability', component: 'lodash', version: '4.17.19', cve: 'CVE-2020-8203', description: 'Lodash 原型污染漏洞', recommendation: '升级到 lodash 4.17.21 或更高版本' },
    { id: 'F007', severity: 'critical', type: 'vulnerability', component: 'spring-core', version: '5.3.0', cve: 'CVE-2022-22965', description: 'Spring Framework 远程代码执行漏洞', recommendation: '升级到 spring-core 5.3.18 或更高版本' },
  ],
  components: [
    { name: 'log4j-core', version: '2.14.1', language: 'java', license: 'Apache-2.0', purl: 'pkg:maven/log4j/log4j-core@2.14.1', findings_count: 1, score: 35 },
    { name: 'jackson-databind', version: '2.9.8', language: 'java', license: 'Apache-2.0', purl: 'pkg:maven/com.fasterxml.jackson/jackson-databind@2.9.8', findings_count: 1, score: 45 },
    { name: 'spring-core', version: '5.3.0', language: 'java', license: 'Apache-2.0', purl: 'pkg:maven/org.springframework/spring-core@5.3.0', findings_count: 1, score: 40 },
    { name: 'spring-boot-starter', version: '2.6.0', language: 'java', license: 'Apache-2.0', purl: 'pkg:maven/org.springframework.boot/spring-boot-starter@2.6.0', findings_count: 0, score: 85 },
    { name: 'react', version: '^18.0.0', language: 'javascript', license: 'MIT', purl: 'pkg:npm/react@18.0.0', findings_count: 1, score: 70 },
    { name: 'gson', version: '2.8.5', language: 'java', license: 'Apache-2.0', purl: 'pkg:maven/com.google.code.gson/gson@2.8.5', findings_count: 0, score: 80 },
    { name: 'lodash', version: '4.17.19', language: 'javascript', license: 'MIT', purl: 'pkg:npm/lodash@4.17.19', findings_count: 1, score: 55 },
    { name: 'event-stream', version: '3.3.6', language: 'javascript', license: 'MIT', purl: 'pkg:npm/event-stream@3.3.6', findings_count: 1, score: 25 },
  ],
  sbom: [
    { name: 'log4j-core', version: '2.14.1', language: 'java', license: 'Apache-2.0', purl: 'pkg:maven/log4j/log4j-core@2.14.1' },
    { name: 'jackson-databind', version: '2.9.8', language: 'java', license: 'Apache-2.0', purl: 'pkg:maven/com.fasterxml.jackson/jackson-databind@2.9.8' },
    { name: 'spring-core', version: '5.3.0', language: 'java', license: 'Apache-2.0', purl: 'pkg:maven/org.springframework/spring-core@5.3.0' },
    { name: 'spring-boot-starter', version: '2.6.0', language: 'java', license: 'Apache-2.0', purl: 'pkg:maven/org.springframework.boot/spring-boot-starter@2.6.0' },
    { name: 'react', version: '18.2.0', language: 'javascript', license: 'MIT', purl: 'pkg:npm/react@18.2.0' },
    { name: 'gson', version: '2.8.5', language: 'java', license: 'Apache-2.0', purl: 'pkg:maven/com.google.code.gson/gson@2.8.5' },
    { name: 'lodash', version: '4.17.19', language: 'javascript', license: 'MIT', purl: 'pkg:npm/lodash@4.17.19' },
  ],
  license_analysis: {
    permissive: ['Apache-2.0', 'MIT', 'BSD-3-Clause'],
    restrictive: ['GPL-2.0', 'LGPL-3.0'],
    prohibited: [],
    unknown: [],
    details: [
      { name: 'Apache-2.0', count: 4, status: 'permissive', status_label: '允许', color: '#339900' },
      { name: 'MIT', count: 3, status: 'permissive', status_label: '允许', color: '#339900' },
    ],
  },
}

const dimensionLabels = {
  vulnerability_density: '漏洞密度',
  exploit_difficulty: '利用难度',
  malicious_risk: '恶意风险',
  license_risk: '许可证风险',
  source_risk: '来源风险',
  version_policy: '版本策略',
}

const dimensionWeights = {
  vulnerability_density: '25%',
  exploit_difficulty: '20%',
  malicious_risk: '20%',
  license_risk: '15%',
  source_risk: '10%',
  version_policy: '10%',
}

// Generate radar chart points as SVG polygon
function generateRadarPoints(scores, size = 140) {
  const cx = size, cy = size, r = size - 20
  const labels = Object.keys(scores)
  const angleStep = (2 * Math.PI) / labels.length
  const startAngle = -Math.PI / 2

  const points = labels.map((label, i) => {
    const angle = startAngle + i * angleStep
    const value = (scores[label] || 0) / 100
    const x = cx + r * value * Math.cos(angle)
    const y = cy + r * value * Math.sin(angle)
    return `${x},${y}`
  }).join(' ')

  // Grid levels
  const grids = [0.25, 0.5, 0.75, 1.0].map(level => {
    return labels.map((_, i) => {
      const angle = startAngle + i * angleStep
      const x = cx + r * level * Math.cos(angle)
      const y = cy + r * level * Math.sin(angle)
      return `${x},${y}`
    }).join(' ')
  })

  // Axis lines and labels
  const axes = labels.map((label, i) => {
    const angle = startAngle + i * angleStep
    const x2 = cx + r * Math.cos(angle)
    const y2 = cy + r * Math.sin(angle)
    const lx = cx + (r + 24) * Math.cos(angle)
    const ly = cy + (r + 24) * Math.sin(angle)
    return { label, x2, y2, lx, ly }
  })

  return { points, grids, axes, cx, cy }
}

export default function ScanReport() {
  const { scanId } = useParams()
  const navigate = useNavigate()
  const [tabValue, setTabValue] = useState(0)
  const [downloadError, setDownloadError] = useState('')

  const report = mockReport
  const scores = report.dimension_scores
  const rad = generateRadarPoints(scores, 140)
  const overallLevel = getLevelFromScore(report.overall_score)
  const gaugeColor = severityColor[overallLevel]

  // Gauge arc parameters
  const gaugeRadius = 70
  const gaugeCircumference = 2 * Math.PI * gaugeRadius
  const gaugeOffset = gaugeCircumference * (1 - report.overall_score / 100)

  /**
   * 下载报告：取本次扫描任务下真实的报告记录再下载。
   *
   * 本页展示的图表数据仍是原型占位数据（页面暂未接入路由），因此这里不能假定
   * 报告一定存在——取不到时给可读提示，而不是静默失败。
   */
  const handleDownloadReport = async () => {
    setDownloadError('')
    try {
      const list = await fetchReports({ scanTaskId: scanId })
      const target = (list || [])[0]
      if (!target) {
        setDownloadError('这次扫描还没有生成报告，请先到「报告中心」生成。')
        return
      }
      await downloadWithAuth(getReportDownloadUrl(target.id), `report-${target.id}.json`)
    } catch (err) {
      setDownloadError(err.message || '报告下载失败')
    }
  }

  return (
    <Box>
      {/* Header */}
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 3 }}>
        <IconButton onClick={() => navigate('/history')} size="small">
          <ArrowBackIcon />
        </IconButton>
        <Typography variant="h5" sx={{ fontWeight: 600, flexGrow: 1 }}>
          扫描报告
        </Typography>
        <Tooltip title="下载 JSON 报告">
          <Button variant="outlined" size="small" startIcon={<DownloadIcon />} aria-label="scan-report-download" onClick={handleDownloadReport} sx={{ textTransform: 'none' }}>
            下载报告
          </Button>
        </Tooltip>
      </Box>

      {downloadError && <Alert severity="warning" sx={{ mb: 2 }} onClose={() => setDownloadError('')}>{downloadError}</Alert>}

      {/* Summary Cards */}
      <Grid container spacing={2} sx={{ mb: 3 }}>
        <Grid item xs={12} md={3}>
          <Card sx={{ borderRadius: 2, textAlign: 'center', py: 2 }}>
            <Typography variant="body2" sx={{ color: 'text.secondary', mb: 0.5 }}>项目名称</Typography>
            <Typography variant="h6" sx={{ fontWeight: 600 }}>{report.project_name}</Typography>
            <Typography variant="caption" sx={{ color: '#999999' }}>扫描时间: {new Date(report.scan_time).toLocaleString()}</Typography>
          </Card>
        </Grid>
        <Grid item xs={6} md={3}>
          <Card sx={{ borderRadius: 2, textAlign: 'center', py: 2 }}>
            <Typography variant="body2" sx={{ color: 'text.secondary', mb: 0.5 }}>组件总数</Typography>
            <Typography variant="h4" sx={{ fontWeight: 700, color: '#2D6BE6' }}>{report.total_components}</Typography>
          </Card>
        </Grid>
        <Grid item xs={6} md={3}>
          <Card sx={{ borderRadius: 2, textAlign: 'center', py: 2 }}>
            <Typography variant="body2" sx={{ color: 'text.secondary', mb: 0.5 }}>发现总数</Typography>
            <Typography variant="h4" sx={{ fontWeight: 700, color: severityColor.critical }}>{report.total_findings}</Typography>
          </Card>
        </Grid>
        <Grid item xs={12} md={3}>
          <Card sx={{ borderRadius: 2, textAlign: 'center', py: 2, borderLeft: `4px solid ${gaugeColor}` }}>
            <Typography variant="body2" sx={{ color: 'text.secondary', mb: 0.5 }}>综合评分</Typography>
            <Typography variant="h4" sx={{ fontWeight: 700, color: gaugeColor }}>{formatScore(report.overall_score)}</Typography>
            <Chip label={severityLabel[overallLevel]} size="small" sx={{ bgcolor: gaugeColor, color: '#fff', fontWeight: 500, mt: 0.5 }} />
          </Card>
        </Grid>
      </Grid>

      {/* Tabs */}
      <Tabs
        value={tabValue}
        onChange={(_, v) => setTabValue(v)}
        sx={{ mb: 3, borderBottom: 1, borderColor: 'divider' }}
        variant="scrollable"
        scrollButtons="auto"
      >
        <Tab label="综合评分" />
        <Tab label={`风险列表 (${report.findings.length})`} />
        <Tab label={`组件详情 (${report.components.length})`} />
        <Tab label={`SBOM 清单 (${report.sbom.length})`} />
        <Tab label="许可证分析" />
      </Tabs>

      {/* Tab 0: 综合评分 */}
      {tabValue === 0 && (
        <Grid container spacing={2}>
          {/* Radar Chart */}
          <Grid item xs={12} md={5}>
            <Card sx={{ borderRadius: 2 }}>
              <CardHeader title="六维评分雷达图" titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }} />
              <CardContent sx={{ display: 'flex', justifyContent: 'center', pt: 0 }}>
                <Box sx={{ position: 'relative', width: 300, height: 300 }}>
                  <svg viewBox="0 0 280 280" width="280" height="280">
                    {/* Grid levels */}
                    {rad.grids.map((points, i) => (
                      <polygon key={i} points={points} fill="none" stroke="#E6E6E6" strokeWidth="1" />
                    ))}
                    {/* Axis lines */}
                    {rad.axes.map((axis, i) => (
                      <line key={i} x1={rad.cx} y1={rad.cy} x2={axis.x2} y2={axis.y2} stroke="#E6E6E6" strokeWidth="1" />
                    ))}
                    {/* Data polygon */}
                    <polygon points={rad.points} fill="rgba(37, 99, 235, 0.2)" stroke="#2D6BE6" strokeWidth="2" />
                    {/* Data points */}
                    {rad.points.split(' ').map((pt, i) => {
                      const [x, y] = pt.split(',').map(Number)
                      return <circle key={i} cx={x} cy={y} r="4" fill="#2D6BE6" />
                    })}
                    {/* Labels */}
                    {rad.axes.map((axis, i) => {
                      const labelKey = Object.keys(scores)[i]
                      return (
                        <text key={i} x={axis.lx} y={axis.ly} textAnchor="middle" dominantBaseline="middle" fontSize="11" fill="#666666">
                          {dimensionLabels[labelKey]}
                        </text>
                      )
                    })}
                  </svg>
                </Box>
              </CardContent>
            </Card>
          </Grid>

          {/* Score Gauge & Dimensions */}
          <Grid item xs={12} md={7}>
            <Card sx={{ borderRadius: 2, mb: 2 }}>
              <CardHeader title="六维评分明细" titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }} />
              <CardContent sx={{ pt: 0 }}>
                {Object.entries(scores).map(([key, value]) => (
                  <Box key={key} sx={{ mb: 1.5 }}>
                    <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 0.5 }}>
                      <Typography variant="body2" sx={{ fontWeight: 500 }}>
                        {dimensionLabels[key]}
                        <Typography variant="caption" sx={{ color: '#999999', ml: 0.5 }}>(权重 {dimensionWeights[key]})</Typography>
                      </Typography>
                      <Typography variant="body2" sx={{ fontWeight: 600, color: severityColor[getLevelFromScore(value)] }}>
                        {formatScore(value)}
                      </Typography>
                    </Box>
                    <LinearProgress
                      variant="determinate"
                      value={value}
                      sx={{
                        height: 8,
                        borderRadius: 4,
                        bgcolor: '#E6E6E6',
                        '& .MuiLinearProgress-bar': {
                          bgcolor: severityColor[getLevelFromScore(value)],
                          borderRadius: 4,
                          transition: 'transform 1s ease',
                        },
                      }}
                    />
                  </Box>
                ))}
              </CardContent>
            </Card>

            {/* Summary */}
            <Card sx={{ borderRadius: 2 }}>
              <CardContent>
                <Grid container spacing={2}>
                  <Grid item xs={4} sx={{ textAlign: 'center' }}>
                    <Typography variant="h5" sx={{ fontWeight: 700, color: '#2D6BE6' }}>{report.total_components}</Typography>
                    <Typography variant="caption" sx={{ color: 'text.secondary' }}>组件数</Typography>
                  </Grid>
                  <Grid item xs={4} sx={{ textAlign: 'center' }}>
                    <Typography variant="h5" sx={{ fontWeight: 700, color: '#FF3333' }}>{report.total_findings}</Typography>
                    <Typography variant="caption" sx={{ color: 'text.secondary' }}>发现数</Typography>
                  </Grid>
                  <Grid item xs={4} sx={{ textAlign: 'center' }}>
                    <Typography variant="h5" sx={{ fontWeight: 700, color: gaugeColor }}>{formatScore(report.overall_score)}</Typography>
                    <Typography variant="caption" sx={{ color: 'text.secondary' }}>综合评分</Typography>
                  </Grid>
                </Grid>
              </CardContent>
            </Card>
          </Grid>
        </Grid>
      )}

      {/* Tab 1: 风险列表 */}
      {tabValue === 1 && (
        <Card sx={{ borderRadius: 2 }}>
          <TableContainer>
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell sx={{ fontWeight: 600 }}>ID</TableCell>
                  <TableCell sx={{ fontWeight: 600 }}>严重级别</TableCell>
                  <TableCell sx={{ fontWeight: 600 }}>类型</TableCell>
                  <TableCell sx={{ fontWeight: 600 }}>组件</TableCell>
                  <TableCell sx={{ fontWeight: 600 }}>版本</TableCell>
                  <TableCell sx={{ fontWeight: 600 }}>CVE</TableCell>
                  <TableCell sx={{ fontWeight: 600 }}>描述</TableCell>
                  <TableCell sx={{ fontWeight: 600 }}>修复建议</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {report.findings.map((f) => (
                  <TableRow key={f.id} sx={{ '&:hover': { bgcolor: '#F2F2F2' }, bgcolor: f.severity === 'critical' ? 'rgba(255, 51, 51, 0.10)' : 'inherit' }}>
                    <TableCell>
                      <Typography variant="body2" sx={{ fontWeight: 500, fontSize: 12 }}>{f.id}</Typography>
                    </TableCell>
                    <TableCell>
                      <Chip label={severityLabel[f.severity]} size="small" sx={{ bgcolor: severityColor[f.severity], color: '#fff', fontSize: 11, fontWeight: 600 }} />
                    </TableCell>
                    <TableCell>
                      <Chip label={ruleCategoryLabel[f.type] || f.type} size="small" variant="outlined" sx={{ fontSize: 11, borderColor: ruleCategoryColor[f.type], color: ruleCategoryColor[f.type] }} />
                    </TableCell>
                    <TableCell>
                      <Typography variant="body2" sx={{ fontWeight: 500, fontSize: 13 }}>{f.component}</Typography>
                    </TableCell>
                    <TableCell>
                      <Typography variant="body2" sx={{ fontSize: 12, color: 'text.secondary' }}>{f.version}</Typography>
                    </TableCell>
                    <TableCell>
                      {f.cve ? (
                        <Chip label={f.cve} size="small" sx={{ bgcolor: 'rgba(51, 153, 0, 0.10)', color: '#339900', fontSize: 11, fontWeight: 500 }} />
                      ) : (
                        <Typography variant="body2" sx={{ color: '#999999', fontSize: 12 }}>--</Typography>
                      )}
                    </TableCell>
                    <TableCell>
                      <Typography variant="body2" sx={{ fontSize: 12, maxWidth: 200 }}>{f.description}</Typography>
                    </TableCell>
                    <TableCell>
                      <Typography variant="body2" sx={{ fontSize: 12, maxWidth: 200, color: '#2D6BE6' }}>{f.recommendation}</Typography>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </TableContainer>
        </Card>
      )}

      {/* Tab 2: 组件详情 */}
      {tabValue === 2 && (
        <Grid container spacing={2}>
          {report.components.map((comp) => {
            const compLevel = getLevelFromScore(comp.score)
            return (
              <Grid item xs={12} md={6} lg={4} key={comp.name}>
                <Card sx={{ borderRadius: 2, borderLeft: `4px solid ${severityColor[compLevel]}` }}>
                  <CardContent>
                    <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', mb: 1 }}>
                      <Box>
                        <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>{comp.name}</Typography>
                        <Typography variant="caption" sx={{ color: 'text.secondary' }}>v{comp.version}</Typography>
                      </Box>
                      <Box sx={{ textAlign: 'right' }}>
                        <Typography variant="h6" sx={{ fontWeight: 700, color: severityColor[compLevel], lineHeight: 1 }}>
                          {comp.score}
                        </Typography>
                        <Chip label={severityLabel[compLevel]} size="small" sx={{ bgcolor: severityColor[compLevel], color: '#fff', fontSize: 10, height: 20 }} />
                      </Box>
                    </Box>
                    <Divider sx={{ my: 1 }} />
                    <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap', mb: 1 }}>
                      <Chip label={comp.language} size="small" variant="outlined" sx={{ fontSize: 11 }} />
                      <Chip label={comp.license} size="small" variant="outlined" sx={{ fontSize: 11 }} />
                      <Chip label={`发现: ${comp.findings_count}`} size="small" sx={{ fontSize: 11, bgcolor: comp.findings_count > 0 ? 'rgba(255, 51, 51, 0.10)' : 'rgba(51, 153, 0, 0.10)', color: comp.findings_count > 0 ? '#FF3333' : '#339900' }} />
                    </Box>
                    <Typography variant="caption" sx={{ color: '#999999', display: 'block', wordBreak: 'break-all' }}>
                      {comp.purl}
                    </Typography>
                  </CardContent>
                </Card>
              </Grid>
            )
          })}
        </Grid>
      )}

      {/* Tab 3: SBOM 清单 */}
      {tabValue === 3 && (
        <Card sx={{ borderRadius: 2 }}>
          <TableContainer>
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell sx={{ fontWeight: 600 }}>组件名称</TableCell>
                  <TableCell sx={{ fontWeight: 600 }}>版本</TableCell>
                  <TableCell sx={{ fontWeight: 600 }}>语言</TableCell>
                  <TableCell sx={{ fontWeight: 600 }}>许可证</TableCell>
                  <TableCell sx={{ fontWeight: 600 }}>PURL</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {report.sbom.map((item, i) => (
                  <TableRow key={i}>
                    <TableCell>
                      <Typography variant="body2" sx={{ fontWeight: 500 }}>{item.name}</Typography>
                    </TableCell>
                    <TableCell>
                      <Typography variant="body2">{item.version}</Typography>
                    </TableCell>
                    <TableCell>
                      <Chip label={item.language} size="small" variant="outlined" sx={{ fontSize: 11 }} />
                    </TableCell>
                    <TableCell>
                      <Chip label={item.license} size="small" sx={{ fontSize: 11, bgcolor: 'rgba(51, 153, 0, 0.10)', color: '#339900' }} />
                    </TableCell>
                    <TableCell>
                      <Typography variant="body2" sx={{ fontSize: 12, color: '#999999', maxWidth: 300, overflow: 'hidden', textOverflow: 'ellipsis' }}>
                        {item.purl}
                      </Typography>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </TableContainer>
        </Card>
      )}

      {/* Tab 4: 许可证分析 */}
      {tabValue === 4 && (
        <Grid container spacing={2}>
          {/* Composition Summary */}
          <Grid item xs={12} md={4}>
            <Card sx={{ borderRadius: 2, mb: 2 }}>
              <CardHeader title="许可证分类总览" titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }} />
              <CardContent sx={{ pt: 0 }}>
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 2, mb: 2, p: 2, bgcolor: 'rgba(51, 153, 0, 0.10)', borderRadius: 2 }}>
                  <CheckCircleIcon sx={{ color: '#339900', fontSize: 32 }} />
                  <Box>
                    <Typography variant="body2" sx={{ fontWeight: 600, color: '#339900' }}>允许 (Permissive)</Typography>
                    <Typography variant="body2">Apache-2.0, MIT, BSD-3-Clause</Typography>
                  </Box>
                </Box>
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 2, mb: 2, p: 2, bgcolor: 'rgba(255, 128, 0, 0.10)', borderRadius: 2 }}>
                  <WarningAmberIcon sx={{ color: '#FF8000', fontSize: 32 }} />
                  <Box>
                    <Typography variant="body2" sx={{ fontWeight: 600, color: '#FF8000' }}>限制 (Restrictive)</Typography>
                    <Typography variant="body2">GPL-2.0, LGPL-3.0</Typography>
                  </Box>
                </Box>
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 2, p: 2, bgcolor: 'rgba(255, 51, 51, 0.10)', borderRadius: 2 }}>
                  <ErrorIcon sx={{ color: '#FF3333', fontSize: 32 }} />
                  <Box>
                    <Typography variant="body2" sx={{ fontWeight: 600, color: '#FF3333' }}>禁止 (Prohibited)</Typography>
                    <Typography variant="body2">未发现</Typography>
                  </Box>
                </Box>
              </CardContent>
            </Card>
          </Grid>

          {/* License Details */}
          <Grid item xs={12} md={8}>
            <Card sx={{ borderRadius: 2, mb: 2 }}>
              <CardHeader title="许可证分布" titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }} />
              <CardContent sx={{ pt: 0 }}>
                {report.license_analysis.details.map((lic) => (
                  <Box key={lic.name} sx={{ display: 'flex', alignItems: 'center', gap: 2, mb: 1.5, p: 1.5, bgcolor: '#F2F2F2', borderRadius: 1 }}>
                    <Box sx={{ flexGrow: 1 }}>
                      <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 0.5 }}>
                        <Typography variant="body2" sx={{ fontWeight: 500 }}>{lic.name}</Typography>
                        <Typography variant="body2" sx={{ fontWeight: 500, color: lic.color }}>{lic.count} 个组件</Typography>
                      </Box>
                      <LinearProgress
                        variant="determinate"
                        value={(lic.count / report.sbom.length) * 100}
                        sx={{ height: 6, borderRadius: 3, bgcolor: '#E6E6E6', '& .MuiLinearProgress-bar': { bgcolor: lic.color, borderRadius: 3 } }}
                      />
                    </Box>
                    <Chip label={lic.status_label} size="small" sx={{ bgcolor: lic.color, color: '#fff', fontSize: 11, fontWeight: 600 }} />
                  </Box>
                ))}
              </CardContent>
            </Card>

            {/* SPDX Reference */}
            <Card sx={{ borderRadius: 2 }}>
              <CardHeader title="SPDX 许可证分类参考" titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }} />
              <CardContent sx={{ pt: 0 }}>
                <Table size="small">
                  <TableHead>
                    <TableRow>
                      <TableCell sx={{ fontWeight: 600 }}>分类</TableCell>
                      <TableCell sx={{ fontWeight: 600 }}>说明</TableCell>
                      <TableCell sx={{ fontWeight: 600 }}>示例</TableCell>
                    </TableRow>
                  </TableHead>
                  <TableBody>
                    <TableRow>
                      <TableCell><Chip label="允许" size="small" sx={{ bgcolor: '#339900', color: '#fff', fontSize: 11 }} /></TableCell>
                      <TableCell>宽松许可，可自由使用、修改、分发</TableCell>
                      <TableCell>MIT, Apache-2.0, BSD</TableCell>
                    </TableRow>
                    <TableRow>
                      <TableCell><Chip label="限制" size="small" sx={{ bgcolor: '#FF8000', color: '#fff', fontSize: 11 }} /></TableCell>
                      <TableCell>有特定限制条件（如开源要求）</TableCell>
                      <TableCell>GPL, LGPL, MPL</TableCell>
                    </TableRow>
                    <TableRow>
                      <TableCell><Chip label="禁止" size="small" sx={{ bgcolor: '#FF3333', color: '#fff', fontSize: 11 }} /></TableCell>
                      <TableCell>严格禁止使用的许可证</TableCell>
                      <TableCell>AGPL, 自定义限制许可</TableCell>
                    </TableRow>
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          </Grid>
        </Grid>
      )}
    </Box>
  )
}