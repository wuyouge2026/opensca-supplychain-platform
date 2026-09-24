import React, { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import Grid from '@mui/material/Grid'
import CardContent from '@mui/material/CardContent'
import CircularProgress from '@mui/material/CircularProgress'
import Alert from '@mui/material/Alert'
import { RISK_COLORS, STATUS_COLORS, formatDateTime } from '../utils'
import request from '../sdk/request'

const statusLabel = {
  CONFIRMED: '已确认', FALSE_POSITIVE: '误报', FIXED: '已修复',
  WONT_FIX: '不修复', RETESTING: '复测中', OPEN: '待处理',
}

export default function ReviewCenter() {
  const navigate = useNavigate()
  const [findings, setFindings] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    let mounted = true
    setLoading(true)
    request.get('/findings', { params: { status: '' } })
      .then(res => {
        if (mounted) setFindings(Array.isArray(res.data) ? res.data : [])
      })
      .catch(err => { if (mounted) setError(err.message || '加载失败') })
      .finally(() => { if (mounted) setLoading(false) })
    return () => { mounted = false }
  }, [])

  const reviewed = findings.filter(f => f.status !== 'OPEN' && f.status !== null)
  const stats = [
    { label: '待处理', value: findings.filter(f => f.status === 'OPEN').length, color: '#999999' },
    { label: '已确认', value: findings.filter(f => f.status === 'CONFIRMED').length, color: '#2D6BE6' },
    { label: '复测中', value: findings.filter(f => f.status === 'RETESTING').length, color: '#FF8000' },
    { label: '已关闭', value: findings.filter(f => ['FIXED', 'FALSE_POSITIVE', 'WONT_FIX'].includes(f.status)).length, color: '#339900' },
  ]

  return (
    <Box>
      <Typography variant="h4" sx={{ fontWeight: 600, mb: 2.5 }}>复核与复测</Typography>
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
                    <Typography sx={{ textAlign: 'center', py: 4, color: 'text.secondary' }}>暂无风险记录</Typography>
                  </TableCell>
                </TableRow>
              ) : findings.map((f) => {
                const rc = RISK_COLORS[f.severity] || {}
                return (
                  <TableRow key={f.id} hover sx={{ cursor: 'pointer' }} onClick={() => navigate('/risks/' + f.id)}>
                    <TableCell><Typography variant="caption" sx={{ fontFamily: 'monospace', fontSize: 11 }}>#{f.id}</Typography></TableCell>
                    <TableCell>
                      <Typography variant="body2" title={f.title} sx={{ fontWeight: 500, maxWidth: 250, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {f.title}
                      </Typography>
                    </TableCell>
                    <TableCell>
                      <Chip label={f.severity || '--'} size="small" sx={{ bgcolor: rc.bg || '#F2F2F2', color: rc.text || '#999999', fontSize: 11, fontWeight: 500 }} />
                    </TableCell>
                    <TableCell>
                      <Chip label={statusLabel[f.status] || f.status || '--'} size="small"
                        sx={{ bgcolor: STATUS_COLORS?.[f.status]?.bg || '#F2F2F2', color: STATUS_COLORS?.[f.status]?.text || '#999999', fontSize: 11 }} />
                    </TableCell>
                    <TableCell>
                      {/* 组件列必须收口：Maven 坐标（org.apache.tomcat.embed:tomcat-embed-core@10.1.31）
                          会把这一列撑到 800px+，整张表溢出视口，把「操作」列挤出屏幕（实测）。 */}
                      <Typography variant="caption" title={`${f.componentName || '--'}@${f.componentVersion || '--'}`}
                        sx={{ display: 'block', maxWidth: 200, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {f.componentName || '--'}@{f.componentVersion || '--'}
                      </Typography>
                    </TableCell>
                    <TableCell><Typography variant="caption" sx={{ whiteSpace: 'nowrap' }}>{f.createdAt ? formatDateTime(f.createdAt) : '--'}</Typography></TableCell>
                    <TableCell align="center" sx={{ whiteSpace: 'nowrap' }}>
                      <Button size="small" variant="outlined" onClick={(e) => { e.stopPropagation(); navigate('/risks/' + f.id) }}
                        sx={{ textTransform: 'none', fontSize: 12 }}>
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
