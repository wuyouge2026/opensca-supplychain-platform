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
import FileDownloadIcon from '@mui/icons-material/FileDownload'
import { RISK_COLORS } from '../utils'
import { fetchAssets } from '../api/client'

function normalizeAsset(asset) {
  return {
    id: asset.id || asset.asset_id || `${asset.name || 'asset'}:${asset.version || ''}:${asset.ecosystem || ''}`,
    name: asset.name || asset.component_name || '--',
    version: asset.version || asset.component_version || '--',
    ecosystem: asset.ecosystem || '其他',
    vulns: asset.vulns ?? asset.findings_count ?? 0,
    critical: asset.critical ?? asset.critical_count ?? 0,
    score: Math.round(asset.score ?? asset.risk_score ?? 0),
    license: asset.license || asset.license_name || asset.license_spdx_id || '--',
  }
}

export default function AssetCenter() {
  const navigate = useNavigate()
  const [search, setSearch] = useState('')
  const [assets, setAssets] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    let mounted = true
    setLoading(true)
    fetchAssets()
      .then(data => {
        if (mounted) setAssets((data || []).map(normalizeAsset))
      })
      .catch(err => {
        if (mounted) setError(err.message || '资产数据加载失败')
      })
      .finally(() => {
        if (mounted) setLoading(false)
      })
    return () => { mounted = false }
  }, [])

  const filtered = assets.filter(a => !search || a.name.toLowerCase().includes(search.toLowerCase()))

  return (
    <Box>
      <Typography variant="h4" sx={{ fontWeight: 600, mb: 2.5 }}>资产中心</Typography>
      <Card sx={{ borderRadius: 2, mb: 2 }}>
        <CardContent sx={{ py: 1.5, '&:last-child': { pb: 1.5 }, px: 2.5 }}>
          <Grid container spacing={2} alignItems="center">
            <Grid item xs={12} sm={6}>
              <TextField fullWidth size="small" placeholder="搜索组件名称..." value={search} onChange={(e) => setSearch(e.target.value)}
                InputProps={{ startAdornment: <InputAdornment position="start"><SearchIcon sx={{ fontSize: 18, color: '#8c8c8c' }} /></InputAdornment> }} />
            </Grid>
            <Grid item xs={6} sm={3}>
              <Button fullWidth variant="outlined" startIcon={<FileDownloadIcon />} sx={{ textTransform: 'none', borderRadius: 6 }}>导出 CSV</Button>
            </Grid>
            <Grid item xs={6} sm={3}>
              <Button fullWidth variant="outlined" sx={{ textTransform: 'none', borderRadius: 6 }}>许可证分析</Button>
            </Grid>
          </Grid>
        </CardContent>
      </Card>
      <Card sx={{ borderRadius: 2 }}>
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>组件名称</TableCell>
                <TableCell>版本</TableCell>
                <TableCell>生态</TableCell>
                <TableCell>漏洞总数</TableCell>
                <TableCell>严重漏洞</TableCell>
                <TableCell>风险评分</TableCell>
                <TableCell>许可证</TableCell>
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
                    暂无资产数据
                  </TableCell>
                </TableRow>
              )}
              {!loading && !error && filtered.map((a) => {
                const riskLevel = a.score >= 80 ? 'critical' : a.score >= 60 ? 'high' : a.score >= 30 ? 'medium' : 'low'
                const rc = RISK_COLORS[riskLevel] || {}
                return (
                  <TableRow key={a.id} hover sx={{ cursor: 'pointer' }} onClick={() => navigate(`/assets/${a.id}`)}>
                    <TableCell><Typography variant="body2" sx={{ fontWeight: 500 }}>{a.name}</Typography></TableCell>
                    <TableCell><Typography variant="caption">{a.version}</Typography></TableCell>
                    <TableCell><Chip label={a.ecosystem} size="small" variant="outlined" sx={{ fontSize: 11 }} /></TableCell>
                    <TableCell><Typography sx={{ fontWeight: 600, color: a.vulns > 5 ? '#F5222D' : 'inherit' }}>{a.vulns}</Typography></TableCell>
                    <TableCell><Typography sx={{ fontWeight: 700, color: a.critical > 0 ? '#F5222D' : 'inherit' }}>{a.critical}</Typography></TableCell>
                    <TableCell><Chip label={a.score} size="small" sx={{ bgcolor: rc.bg, color: rc.text, fontWeight: 600, fontSize: 12 }} /></TableCell>
                    <TableCell><Typography variant="caption">{a.license}</Typography></TableCell>
                    <TableCell align="center">
                      <Button size="small" variant="outlined" sx={{ textTransform: 'none', fontSize: 12, borderRadius: 6 }}
                        onClick={(e) => { e.stopPropagation(); navigate(`/assets/${a.id}`) }}>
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
