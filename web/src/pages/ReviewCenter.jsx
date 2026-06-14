import React from 'react'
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
import { STATUS_COLORS, formatDateTime } from '../utils'

const mockReviews = [
  { id: 'REV-001', project: 'spring-boot-app', riskId: 'CVE-2024-1234', title: 'Apache Log4j 远程代码执行漏洞', severity: '高危', status: 'pending', reviewer: '张工', createdAt: '2026-06-13T14:30:00' },
  { id: 'REV-002', project: 'node-api-service', riskId: 'CVE-2024-5678', title: 'lodash 原型污染漏洞', severity: '极危', status: 'confirmed', reviewer: '李工', createdAt: '2026-06-13T11:45:00' },
  { id: 'REV-003', project: 'react-frontend', riskId: 'CVE-2024-9012', title: 'axios SSRF 漏洞', severity: '中危', status: 'remediating', reviewer: '王工', createdAt: '2026-06-12T16:10:00' },
  { id: 'REV-004', project: 'python-ml-pipeline', riskId: 'CVE-2024-3456', title: 'urllib3 请求伪造', severity: '低危', status: 'retested', reviewer: '赵工', createdAt: '2026-06-11T10:00:00' },
  { id: 'REV-005', project: 'go-micro-service', riskId: 'CVE-2024-7890', title: 'Golang net/http 请求走私', severity: '高危', status: 'closed', reviewer: '张工', createdAt: '2026-06-10T09:30:00' },
]

export default function ReviewCenter() {
  const navigate = useNavigate()
  return (
    <Box>
      <Typography variant="h4" sx={{ fontWeight: 600, mb: 2.5 }}>复核与复测</Typography>
      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        {[
          { label: '待处理', value: 1, color: '#8C8C8C' },
          { label: '复核中', value: 1, color: '#1677FF' },
          { label: '整改中', value: 1, color: '#FA8C16' },
          { label: '已完成', value: 2, color: '#52C41A' },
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
                <TableCell>复核编号</TableCell>
                <TableCell>项目</TableCell>
                <TableCell>风险标题</TableCell>
                <TableCell>严重程度</TableCell>
                <TableCell>状态</TableCell>
                <TableCell>复核人</TableCell>
                <TableCell>创建时间</TableCell>
                <TableCell align="center">操作</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {mockReviews.map((r) => {
                const sc = STATUS_COLORS[r.status] || {}
                return (
                  <TableRow key={r.id} hover sx={{ cursor: 'pointer' }} onClick={() => navigate(`/reviews/${r.id}`)}>
                    <TableCell><Typography variant="body2" sx={{ fontWeight: 500, color: '#1677FF' }}>{r.id}</Typography></TableCell>
                    <TableCell>{r.project}</TableCell>
                    <TableCell><Typography variant="body2" sx={{ maxWidth: 280, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{r.title}</Typography></TableCell>
                    <TableCell><Chip label={r.severity} size="small" sx={{ bgcolor: '#fff1f0', color: '#CF1322', fontSize: 11 }} /></TableCell>
                    <TableCell><Chip label={sc.label || r.status} size="small" sx={{ bgcolor: sc.bg, color: sc.text, fontSize: 11 }} /></TableCell>
                    <TableCell>{r.reviewer}</TableCell>
                    <TableCell><Typography variant="caption">{formatDateTime(r.createdAt)}</Typography></TableCell>
                    <TableCell align="center">
                      <Button size="small" variant="outlined" sx={{ textTransform: 'none', fontSize: 12, borderRadius: 6 }}
                        onClick={(e) => { e.stopPropagation(); navigate(`/reviews/${r.id}`) }}>
                        复核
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
