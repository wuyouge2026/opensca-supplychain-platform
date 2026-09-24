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
import Grid from '@mui/material/Grid'
import CircularProgress from '@mui/material/CircularProgress'
import Alert from '@mui/material/Alert'
import { RISK_COLORS, formatDateTime } from '../utils'
import request from '../sdk/request'

export default function RetestCenter() {
  const navigate = useNavigate()
  const [findings, setFindings] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    let mounted = true
    setLoading(true)
    Promise.all([
      request.get('/findings', { params: { status: 'RETESTING' } }),
    ])
      .then(([res1]) => {
        if (!mounted) return
        const retesting = Array.isArray(res1.data) ? res1.data : []
        setFindings(retesting)
      })
      .catch(err => { if (mounted) setError(err.message || '加载复测数据失败') })
      .finally(() => { if (mounted) setLoading(false) })
    return () => { mounted = false }
  }, [])

  const stats = [
    { label: '复测中', value: findings.filter(f => f.status === 'RETESTING').length, color: '#FF8000' },
    { label: '总计', value: findings.length, color: '#2D6BE6' },
  ]

  return (
    <Box>
      <Typography variant="h4" sx={{ fontWeight: 600, mb: 2.5 }}>复测中心</Typography>
      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        {stats.map((s, i) => (
          <Grid item xs={6} sm={3} key={i}>
            <Card sx={{ borderRadius: 2 }}>
              <CardContent sx={{ textAlign: 'center', py: 2 }}>
                <Typography variant="h4" sx={{ fontWeight: 700, color: s.color }}>{s.value}</Typography>
                <Typography variant="caption" sx={{ color: 'text.secondary' }}>{s.label}</Typography>
              </CardContent>
            </Card>
          </Grid>
        ))}
      </Grid>
      <Card sx={{ borderRadius: 2 }}>
        {loading ? (
          <Box sx={{ display: 'flex', justifyContent: 'center', py: 8 }}><CircularProgress /></Box>
        ) : error ? (
          <Box sx={{ p: 3 }}><Alert severity="error">{error}</Alert></Box>
        ) : (
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>#</TableCell>
                <TableCell>风险标题</TableCell>
                <TableCell>严重程度</TableCell>
                <TableCell>状态</TableCell>
                <TableCell>组件</TableCell>
                <TableCell>创建时间</TableCell>
                <TableCell align="center">操作</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {findings.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={7}>
                    <Typography sx={{ textAlign: 'center', py: 4, color: 'text.secondary' }}>暂无复测记录</Typography>
                  </TableCell>
                </TableRow>
              ) : findings.map((f) => {
                const rc = RISK_COLORS[f.severity] || {}
                return (
                  <TableRow key={f.id} hover sx={{ cursor: 'pointer' }} onClick={() => navigate('/retests/' + f.id)}>
                    <TableCell><Typography variant="caption" sx={{ fontFamily: 'monospace', fontSize: 11 }}>#{f.id}</Typography></TableCell>
                    <TableCell>
                      <Typography variant="body2" sx={{ fontWeight: 500, maxWidth: 280, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {f.title}
                      </Typography>
                    </TableCell>
                    <TableCell>
                      <Chip label={f.severity || '--'} size="small" sx={{ bgcolor: rc.bg || '#F2F2F2', color: rc.text || '#999999', fontSize: 11, fontWeight: 500 }} />
                    </TableCell>
                    <TableCell>
                      <Chip label={f.status || '--'} size="small" sx={{ bgcolor: f.status === 'RETESTING' ? 'rgba(255, 128, 0, 0.10)' : '#F2F2F2', color: f.status === 'RETESTING' ? '#FF8000' : '#999999', fontSize: 11 }} />
                    </TableCell>
                    <TableCell>
                      {/* 组件列同样要收口：长 Maven 坐标（group:artifact@version）会把整表撑出视口，
                          把「操作」列挤出屏幕 */}
                      <Typography variant="caption" title={`${f.componentName || '--'}@${f.componentVersion || '--'}`}
                        sx={{ display: 'block', maxWidth: 200, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {f.componentName || '--'}@{f.componentVersion || '--'}
                      </Typography>
                    </TableCell>
                    <TableCell><Typography variant="caption" sx={{ whiteSpace: 'nowrap' }}>{f.createdAt ? formatDateTime(f.createdAt) : '--'}</Typography></TableCell>
                    <TableCell align="center" sx={{ whiteSpace: 'nowrap' }}>
                      <Button size="small" variant="outlined" sx={{ textTransform: 'none', fontSize: 12, borderRadius: 6 }}
                        onClick={(e) => { e.stopPropagation(); navigate('/risks/' + f.id) }}>
                        查看
                      </Button>
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        </TableContainer>
        )}
      </Card>
    </Box>
  )
}
