import React from 'react'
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
import { STATUS_COLORS, formatDateTime } from '../utils'

const mockRetests = [
  { id: 'RT-001', project: 'spring-boot-app', riskId: 'CVE-2024-1234', title: 'Log4j RCE', severity: '高危', status: 'pending', tester: '王工', createdAt: '2026-06-14T09:00:00' },
  { id: 'RT-002', project: 'node-api-service', riskId: 'CVE-2024-5678', title: 'lodash 原型污染', severity: '极危', status: 'retested', tester: '李工', createdAt: '2026-06-13T15:30:00' },
  { id: 'RT-003', project: 'react-frontend', riskId: 'CVE-2024-9012', title: 'axios SSRF', severity: '中危', status: 'closed', tester: '赵工', createdAt: '2026-06-12T11:00:00' },
]

export default function RetestCenter() {
  const navigate = useNavigate()
  return (
    <Box>
      <Typography variant="h4" sx={{ fontWeight: 600, mb: 2.5 }}>复测中心</Typography>
      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        {[
          { label: '待复测', value: 1, color: '#FA8C16' },
          { label: '已复测', value: 1, color: '#1677FF' },
          { label: '已关闭', value: 1, color: '#52C41A' },
          { label: '总计', value: 3, color: '#1677FF' },
        ].map((s, i) => (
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
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>复测编号</TableCell>
                <TableCell>项目</TableCell>
                <TableCell>风险标题</TableCell>
                <TableCell>严重程度</TableCell>
                <TableCell>状态</TableCell>
                <TableCell>测试人</TableCell>
                <TableCell>创建时间</TableCell>
                <TableCell align="center">操作</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {mockRetests.map((r) => {
                const sc = STATUS_COLORS[r.status] || {}
                return (
                  <TableRow key={r.id} hover sx={{ cursor: 'pointer' }} onClick={() => navigate(`/retests/${r.id}`)}>
                    <TableCell><Typography variant="body2" sx={{ fontWeight: 500, color: '#1677FF' }}>{r.id}</Typography></TableCell>
                    <TableCell>{r.project}</TableCell>
                    <TableCell><Typography variant="body2" sx={{ maxWidth: 250, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{r.title}</Typography></TableCell>
                    <TableCell><Chip label={r.severity} size="small" sx={{ bgcolor: '#fff1f0', color: '#CF1322', fontSize: 11 }} /></TableCell>
                    <TableCell><Chip label={sc.label || r.status} size="small" sx={{ bgcolor: sc.bg, color: sc.text, fontSize: 11 }} /></TableCell>
                    <TableCell>{r.tester}</TableCell>
                    <TableCell><Typography variant="caption">{formatDateTime(r.createdAt)}</Typography></TableCell>
                    <TableCell align="center">
                      <Button size="small" variant="outlined" sx={{ textTransform: 'none', fontSize: 12, borderRadius: 6 }}
                        onClick={(e) => { e.stopPropagation(); navigate(`/retests/${r.id}`) }}>
                        复测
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
