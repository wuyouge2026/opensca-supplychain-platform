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
import Grid from '@mui/material/Grid'
import Alert from '@mui/material/Alert'
import CircularProgress from '@mui/material/CircularProgress'
import SearchIcon from '@mui/icons-material/Search'
import AddIcon from '@mui/icons-material/Add'
import { RISK_COLORS, getLevelFromScore, formatDateTime } from '../utils'
import { fetchProjects } from '../api/client'

function normalizeProject(project) {
  const score = Math.round(project.latest_score ?? project.score ?? 0)
  return {
    id: project.project_id || project.id || project.project_name,
    name: project.project_name || project.name || '--',
    version: project.version || '--',
    scans: project.total_scans ?? project.scans ?? 0,
    components: project.total_assets ?? project.components ?? 0,
    risks: project.total_findings ?? project.risks ?? 0,
    score,
    level: project.latest_level || project.level || getLevelFromScore(score),
    lastScan: project.last_scan_at || project.updated_at || project.created_at || '',
  }
}

export default function ProjectCenter() {
  const navigate = useNavigate()
  const [search, setSearch] = useState('')
  const [projects, setProjects] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    let mounted = true
    setLoading(true)
    fetchProjects()
      .then(data => {
        if (mounted) setProjects((data || []).map(normalizeProject))
      })
      .catch(err => {
        if (mounted) setError(err.message || '项目数据加载失败')
      })
      .finally(() => {
        if (mounted) setLoading(false)
      })
    return () => { mounted = false }
  }, [])

  const filtered = projects.filter(p => !search || p.name.toLowerCase().includes(search.toLowerCase()))

  const stats = [
    { label: '项目总数', value: projects.length, color: '#1677FF' },
    { label: '总扫描数', value: projects.reduce((s, p) => s + p.scans, 0), color: '#52C41A' },
    { label: '高危项目', value: projects.filter(p => p.level === 'high' || p.level === 'critical').length, color: '#F5222D' },
    { label: '总组件数', value: projects.reduce((s, p) => s + p.components, 0), color: '#13C2C2' },
  ]

  return (
    <Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2.5 }}>
        <Typography variant="h4" sx={{ fontWeight: 600 }}>项目中心</Typography>
        <Button variant="contained" startIcon={<AddIcon />} sx={{ textTransform: 'none', borderRadius: 6 }}>
          新建项目
        </Button>
      </Box>

      {/* Stats */}
      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        {stats.map((s, i) => (
          <Grid item xs={6} sm={3} key={i}>
            <Card sx={{ borderRadius: 2, '&:hover': { boxShadow: '0 2px 8px rgba(0,0,0,0.08)' } }}>
              <CardContent sx={{ py: 2, px: 2.5, '&:last-child': { pb: 2 } }}>
                <Typography variant="caption" sx={{ color: 'text.secondary', fontWeight: 500 }}>{s.label}</Typography>
                <Typography variant="h4" sx={{ fontWeight: 700, color: s.color, mt: 0.5 }}>{s.value}</Typography>
              </CardContent>
            </Card>
          </Grid>
        ))}
      </Grid>

      {/* Search */}
      <Card sx={{ borderRadius: 2, mb: 2 }}>
        <CardContent sx={{ py: 1.5, '&:last-child': { pb: 1.5 }, px: 2.5 }}>
          <TextField
            fullWidth size="small" placeholder="搜索项目名称..."
            value={search} onChange={(e) => setSearch(e.target.value)}
            InputProps={{ startAdornment: <InputAdornment position="start"><SearchIcon sx={{ fontSize: 18, color: '#8c8c8c' }} /></InputAdornment> }}
            sx={{ '& .MuiOutlinedInput-root': { bgcolor: '#f5f5f5', borderRadius: 2, '& fieldset': { border: 'none' } } }}
          />
        </CardContent>
      </Card>

      {/* Table */}
      <Card sx={{ borderRadius: 2 }}>
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>项目名称</TableCell>
                <TableCell>版本</TableCell>
                <TableCell align="center">扫描次数</TableCell>
                <TableCell align="center">组件数</TableCell>
                <TableCell align="center">风险数</TableCell>
                <TableCell align="center">综合评分</TableCell>
                <TableCell>最近扫描</TableCell>
                <TableCell align="center">操作</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {loading && (
                <TableRow>
                  <TableCell colSpan={8} align="center" sx={{ py: 4 }}>
                    <CircularProgress size={24} />
                  </TableCell>
                </TableRow>
              )}
              {!loading && error && (
                <TableRow>
                  <TableCell colSpan={8}>
                    <Alert severity="error">{error}</Alert>
                  </TableCell>
                </TableRow>
              )}
              {!loading && !error && filtered.length === 0 && (
                <TableRow>
                  <TableCell colSpan={8} align="center" sx={{ py: 4, color: 'text.secondary' }}>
                    暂无项目数据
                  </TableCell>
                </TableRow>
              )}
              {!loading && !error && filtered.map((p) => {
                const rc = RISK_COLORS[p.level] || {}
                return (
                  <TableRow key={p.id} hover sx={{ cursor: 'pointer' }} onClick={() => navigate(`/projects/${p.id}`)}>
                    <TableCell><Typography variant="body2" sx={{ fontWeight: 500 }}>{p.name}</Typography></TableCell>
                    <TableCell><Typography variant="caption">{p.version}</Typography></TableCell>
                    <TableCell align="center"><Chip label={p.scans} size="small" variant="outlined" sx={{ fontSize: 11 }} /></TableCell>
                    <TableCell align="center">{p.components}</TableCell>
                    <TableCell align="center"><Typography sx={{ fontWeight: 600, color: p.risks > 20 ? '#F5222D' : 'inherit' }}>{p.risks}</Typography></TableCell>
                    <TableCell align="center">
                      <Chip label={p.score} size="small" sx={{ bgcolor: rc.bg, color: rc.text, fontWeight: 600, fontSize: 12 }} />
                    </TableCell>
                    <TableCell><Typography variant="caption">{formatDateTime(p.lastScan)}</Typography></TableCell>
                    <TableCell align="center">
                      <Button size="small" variant="outlined" sx={{ textTransform: 'none', fontSize: 12, borderRadius: 6 }}
                        onClick={(e) => { e.stopPropagation(); navigate(`/projects/${p.id}`) }}>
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
