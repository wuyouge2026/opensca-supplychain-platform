import React, { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import TextField from '@mui/material/TextField'
import InputAdornment from '@mui/material/InputAdornment'
import Select from '@mui/material/Select'
import MenuItem from '@mui/material/MenuItem'
import FormControl from '@mui/material/FormControl'
import InputLabel from '@mui/material/InputLabel'
import Grid from '@mui/material/Grid'
import Alert from '@mui/material/Alert'
import CircularProgress from '@mui/material/CircularProgress'
import SearchIcon from '@mui/icons-material/Search'
import { RISK_COLORS, STATUS_COLORS, formatDateTime } from '../utils'
import { fetchFindings } from '../api/client'

const statusAlias = {
  待确认: 'open',
  已确认: 'confirmed',
  整改中: 'remediating',
  已复测: 'retested',
  已关闭: 'closed',
  误报: 'false_positive',
  接受风险: 'accepted',
  待处理: 'pending',
}

function normalizeFinding(finding) {
  return {
    id: finding.id || finding.finding_id || finding.cveId,
    cveId: finding.cveId || finding.finding_id || finding.rule_id || '--',
    severity: finding.severity || '低危',
    component: finding.component || finding.component_name || '--',
    project: finding.project || finding.project_name || '--',
    status: statusAlias[finding.status] || finding.status || 'open',
    createdAt: finding.created_at || finding.detected_at || finding.updated_at || '',
  }
}

export default function RiskCenter() {
  const navigate = useNavigate()
  const [search, setSearch] = useState('')
  const [severityFilter, setSeverityFilter] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const [findings, setFindings] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    let mounted = true
    setLoading(true)
    fetchFindings()
      .then(data => {
        if (mounted) setFindings((data || []).map(normalizeFinding))
      })
      .catch(err => {
        if (mounted) setError(err.message || '风险数据加载失败')
      })
      .finally(() => {
        if (mounted) setLoading(false)
      })
    return () => { mounted = false }
  }, [])

  const filtered = findings.filter(f => {
    const keyword = search.toLowerCase()
    if (search && !f.cveId.toLowerCase().includes(keyword) && !f.component.toLowerCase().includes(keyword)) return false
    if (severityFilter && f.severity !== severityFilter) return false
    if (statusFilter && f.status !== statusFilter) return false
    return true
  })

  const stats = [
    { label: '极危', value: findings.filter(f => f.severity === '极危').length, color: RISK_COLORS.critical.text },
    { label: '高危', value: findings.filter(f => f.severity === '高危').length, color: RISK_COLORS.high.text },
    { label: '中危', value: findings.filter(f => f.severity === '中危').length, color: RISK_COLORS.medium.text },
    { label: '低危', value: findings.filter(f => f.severity === '低危').length, color: RISK_COLORS.low.text },
  ]

  return (
    <Box>
      <Typography variant="h4" sx={{ fontWeight: 600, mb: 2.5 }}>风险中心</Typography>
      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        {stats.map((s, i) => (
          <Grid item xs={6} sm={3} key={i}>
            <Card sx={{ borderRadius: 2, borderLeft: `4px solid ${s.color}` }}>
              <CardContent sx={{ py: 1.5, px: 2 }}>
                <Typography variant="body2" sx={{ color: 'text.secondary' }}>{s.label}</Typography>
                <Typography variant="h4" sx={{ fontWeight: 700, color: s.color }}>{s.value}</Typography>
              </CardContent>
            </Card>
          </Grid>
        ))}
      </Grid>
      <Card sx={{ borderRadius: 2, mb: 2 }}>
        <CardContent sx={{ py: 1.5, '&:last-child': { pb: 1.5 }, px: 2.5 }}>
          <Grid container spacing={2} alignItems="center">
            <Grid item xs={12} sm={4}>
              <TextField fullWidth size="small" placeholder="搜索 CVE ID / 组件名..." value={search} onChange={(e) => setSearch(e.target.value)}
                InputProps={{ startAdornment: <InputAdornment position="start"><SearchIcon sx={{ fontSize: 18, color: '#8c8c8c' }} /></InputAdornment> }} />
            </Grid>
            <Grid item xs={6} sm={2}>
              <FormControl fullWidth size="small">
                <InputLabel>严重程度</InputLabel>
                <Select value={severityFilter} label="严重程度" onChange={(e) => setSeverityFilter(e.target.value)}>
                  <MenuItem value="">全部</MenuItem>
                  {['极危', '高危', '中危', '低危'].map(s => <MenuItem key={s} value={s}>{s}</MenuItem>)}
                </Select>
              </FormControl>
            </Grid>
            <Grid item xs={6} sm={2}>
              <FormControl fullWidth size="small">
                <InputLabel>状态</InputLabel>
                <Select value={statusFilter} label="状态" onChange={(e) => setStatusFilter(e.target.value)}>
                  <MenuItem value="">全部</MenuItem>
                  {Object.entries(STATUS_COLORS).map(([k, v]) => <MenuItem key={k} value={k}>{v.label}</MenuItem>)}
                </Select>
              </FormControl>
            </Grid>
            <Grid item xs={12} sm={4}>
              <Box sx={{ display: 'flex', gap: 1 }}>
                <Button variant="contained" size="small" sx={{ textTransform: 'none', borderRadius: 6 }}>批量处理</Button>
                <Button variant="outlined" size="small" sx={{ textTransform: 'none', borderRadius: 6 }}>导出</Button>
              </Box>
            </Grid>
          </Grid>
        </CardContent>
      </Card>
      <Card sx={{ borderRadius: 2 }}>
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>CVE ID</TableCell>
                <TableCell>严重程度</TableCell>
                <TableCell>组件</TableCell>
                <TableCell>项目</TableCell>
                <TableCell>状态</TableCell>
                <TableCell>发现时间</TableCell>
                <TableCell align="center">操作</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {loading && (
                <TableRow>
                  <TableCell colSpan={7} align="center" sx={{ py: 4 }}>
                    <CircularProgress size={24} />
                  </TableCell>
                </TableRow>
              )}
              {!loading && error && (
                <TableRow>
                  <TableCell colSpan={7}>
                    <Alert severity="error">{error}</Alert>
                  </TableCell>
                </TableRow>
              )}
              {!loading && !error && filtered.length === 0 && (
                <TableRow>
                  <TableCell colSpan={7} align="center" sx={{ py: 4, color: 'text.secondary' }}>
                    暂无风险数据
                  </TableCell>
                </TableRow>
              )}
              {!loading && !error && filtered.map((f) => {
                const rc = RISK_COLORS[severityLabelRev[f.severity]] || {}
                const sc = STATUS_COLORS[f.status] || {}
                return (
                  <TableRow key={f.id} hover sx={{ cursor: 'pointer' }} onClick={() => navigate(`/risks/${f.cveId}`)}>
                    <TableCell><Typography variant="body2" sx={{ fontWeight: 500, color: '#1677FF', fontSize: 12 }}>{f.cveId}</Typography></TableCell>
                    <TableCell><Chip label={f.severity} size="small" sx={{ bgcolor: rc.bg, color: rc.text, fontSize: 11, fontWeight: 600 }} /></TableCell>
                    <TableCell>{f.component}</TableCell>
                    <TableCell>{f.project}</TableCell>
                    <TableCell><Chip label={sc.label || f.status} size="small" sx={{ bgcolor: sc.bg, color: sc.text, fontSize: 11 }} /></TableCell>
                    <TableCell><Typography variant="caption">{formatDateTime(f.createdAt)}</Typography></TableCell>
                    <TableCell align="center">
                      <Button size="small" variant="outlined" sx={{ textTransform: 'none', fontSize: 12, borderRadius: 6 }}
                        onClick={(e) => { e.stopPropagation(); navigate(`/risks/${f.cveId}`) }}>
                        详情
                      </Button>
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>
    </Box>
  )
}

const severityLabelRev = { '极危': 'critical', '高危': 'high', '中危': 'medium', '低危': 'low' }
