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
import Avatar from '@mui/material/Avatar'
import Alert from '@mui/material/Alert'
import CircularProgress from '@mui/material/CircularProgress'
import SearchIcon from '@mui/icons-material/Search'
import AddIcon from '@mui/icons-material/Add'
import BlockIcon from '@mui/icons-material/Block'
import { RISK_COLORS } from '../utils'
import { fetchSuppliers } from '../api/client'

function normalizeSupplier(supplier) {
  const components = supplier.components || []
  const riskLevel = supplier.risk_level || supplier.level || 'low'
  return {
    id: supplier.supplier_id || supplier.id || supplier.name,
    name: supplier.name || '--',
    packages: supplier.packages ?? (Array.isArray(components) ? components.length : 0),
    risks: supplier.risks ?? supplier.findings_count ?? 0,
    score: supplier.score ?? supplier.security_score ?? 0,
    level: riskLevel,
    status: supplier.blacklist ? 'blacklisted' : (supplier.status || 'active'),
    contact: supplier.contact || supplier.email || supplier.phone || '',
  }
}

export default function SupplierCenter() {
  const navigate = useNavigate()
  const [search, setSearch] = useState('')
  const [suppliers, setSuppliers] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    let mounted = true
    setLoading(true)
    fetchSuppliers()
      .then(data => {
        if (mounted) setSuppliers((data || []).map(normalizeSupplier))
      })
      .catch(err => {
        if (mounted) setError(err.message || '供应商数据加载失败')
      })
      .finally(() => {
        if (mounted) setLoading(false)
      })
    return () => { mounted = false }
  }, [])

  const filtered = suppliers.filter(s => !search || s.name.toLowerCase().includes(search.toLowerCase()))

  return (
    <Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2.5 }}>
        <Typography variant="h4" sx={{ fontWeight: 600 }}>供应商中心</Typography>
        <Button variant="contained" startIcon={<AddIcon />} sx={{ textTransform: 'none', borderRadius: 6 }}>
          添加供应商
        </Button>
      </Box>

      <Card sx={{ borderRadius: 2, mb: 2 }}>
        <CardContent sx={{ py: 1.5, '&:last-child': { pb: 1.5 }, px: 2.5 }}>
          <TextField fullWidth size="small" placeholder="搜索供应商名称..." value={search} onChange={(e) => setSearch(e.target.value)}
            InputProps={{ startAdornment: <InputAdornment position="start"><SearchIcon sx={{ fontSize: 18, color: '#8c8c8c' }} /></InputAdornment> }}
            sx={{ '& .MuiOutlinedInput-root': { bgcolor: '#f5f5f5', borderRadius: 2, '& fieldset': { border: 'none' } } }} />
        </CardContent>
      </Card>

      <Card sx={{ borderRadius: 2 }}>
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>供应商名称</TableCell>
                <TableCell align="center">组件数</TableCell>
                <TableCell align="center">风险数</TableCell>
                <TableCell align="center">安全评分</TableCell>
                <TableCell>状态</TableCell>
                <TableCell>联系方式</TableCell>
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
                    暂无供应商数据
                  </TableCell>
                </TableRow>
              )}
              {!loading && !error && filtered.map((s) => {
                const rc = RISK_COLORS[s.level] || {}
                return (
                  <TableRow key={s.id} hover sx={{ cursor: 'pointer' }} onClick={() => navigate(`/suppliers/${s.id}`)}>
                    <TableCell>
                      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
                        <Avatar sx={{ width: 28, height: 28, fontSize: 11, bgcolor: s.status === 'blacklisted' ? '#8c8c8c' : '#1677FF' }}>
                          {s.name.charAt(0)}
                        </Avatar>
                        <Typography variant="body2" sx={{ fontWeight: 500 }}>{s.name}</Typography>
                      </Box>
                    </TableCell>
                    <TableCell align="center">{s.packages}</TableCell>
                    <TableCell align="center"><Typography sx={{ fontWeight: 600, color: s.risks > 10 ? '#F5222D' : 'inherit' }}>{s.risks}</Typography></TableCell>
                    <TableCell align="center">
                      <Chip label={s.score} size="small" sx={{ bgcolor: rc.bg, color: rc.text, fontWeight: 600, fontSize: 12 }} />
                    </TableCell>
                    <TableCell>
                      <Chip label={s.status === 'blacklisted' ? '黑名单' : '正常'} size="small"
                        icon={s.status === 'blacklisted' ? <BlockIcon sx={{ fontSize: 12 }} /> : undefined}
                        sx={{ bgcolor: s.status === 'blacklisted' ? '#fff1f0' : '#f6ffed', color: s.status === 'blacklisted' ? '#F5222D' : '#52C41A', fontSize: 11 }} />
                    </TableCell>
                    <TableCell><Typography variant="caption">{s.contact || '--'}</Typography></TableCell>
                    <TableCell align="center">
                      <Button size="small" variant="outlined" sx={{ textTransform: 'none', fontSize: 12, borderRadius: 6 }}
                        onClick={(e) => { e.stopPropagation(); navigate(`/suppliers/${s.id}`) }}>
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
