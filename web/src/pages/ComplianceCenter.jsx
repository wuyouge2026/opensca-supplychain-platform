import React, { useState } from 'react'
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
import LinearProgress from '@mui/material/LinearProgress'
import VerifiedIcon from '@mui/icons-material/Verified'
import GppBadIcon from '@mui/icons-material/GppBad'
import HelpOutlineIcon from '@mui/icons-material/HelpOutline'
import WarningAmberIcon from '@mui/icons-material/WarningAmber'

const mockControls = [
  { id: '8.1.1', name: '身份鉴别', severity: '高危', status: '符合', checked: true, findingCount: 0 },
  { id: '8.1.2', name: '访问控制', severity: '高危', status: '部分符合', checked: true, findingCount: 3 },
  { id: '8.1.3', name: '安全审计', severity: '中危', status: '符合', checked: true, findingCount: 0 },
  { id: '8.1.4', name: '入侵防范', severity: '严重', status: '不符合', checked: true, findingCount: 5 },
  { id: '8.1.5', name: '数据完整性', severity: '高危', status: '未覆盖', checked: false, findingCount: 0 },
  { id: '8.1.6', name: '剩余信息保护', severity: '低危', status: '未覆盖', checked: false, findingCount: 0 },
]

const statusIcon = { '符合': <VerifiedIcon />, '部分符合': <WarningAmberIcon />, '不符合': <GppBadIcon />, '未覆盖': <HelpOutlineIcon /> }
const statusColor = { '符合': '#339900', '部分符合': '#FF8000', '不符合': '#FF3333', '未覆盖': '#999999' }

export default function ComplianceCenter() {
  const navigate = useNavigate()
  const compliant = mockControls.filter(c => c.status === '符合').length
  const partial = mockControls.filter(c => c.status === '部分符合').length
  const nonCompliant = mockControls.filter(c => c.status === '不符合').length
  const total = mockControls.length
  const passRate = Math.round((compliant + partial) / total * 100)

  return (
    <Box>
      <Typography variant="h4" sx={{ fontWeight: 600, mb: 2.5 }}>合规中心</Typography>

      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} md={3}>
          <Card sx={{ borderRadius: 2, bgcolor: 'rgba(45, 107, 230, 0.08)', border: '1px solid rgba(45, 107, 230, 0.16)' }}>
            <CardContent sx={{ textAlign: 'center', py: 3 }}>
              <Typography variant="h3" sx={{ fontWeight: 700, color: '#2D6BE6' }}>{passRate}%</Typography>
              <Typography variant="body2" sx={{ color: 'text.secondary', mt: 0.5 }}>合规通过率</Typography>
              <LinearProgress variant="determinate" value={passRate}
                sx={{ mt: 1.5, height: 6, borderRadius: 3, bgcolor: 'rgba(45, 107, 230, 0.10)', '& .MuiLinearProgress-bar': { bgcolor: '#2D6BE6' } }} />
            </CardContent>
          </Card>
        </Grid>
        {[
          { label: '符合', value: compliant, color: '#339900', bg: 'rgba(51, 153, 0, 0.10)' },
          { label: '部分符合', value: partial, color: '#FF8000', bg: 'rgba(255, 128, 0, 0.10)' },
          { label: '不符合', value: nonCompliant, color: '#FF3333', bg: 'rgba(255, 51, 51, 0.10)' },
        ].map((item, i) => (
          <Grid item xs={4} md={3} key={i}>
            <Card sx={{ borderRadius: 2, border: `1px solid ${item.bg}` }}>
              <CardContent sx={{ textAlign: 'center', py: 2.5 }}>
                <Typography variant="h3" sx={{ fontWeight: 700, color: item.color }}>{item.value}</Typography>
                <Typography variant="body2" sx={{ color: 'text.secondary', mt: 0.5 }}>{item.label}</Typography>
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
                <TableCell>控制项编号</TableCell>
                <TableCell>控制项名称</TableCell>
                <TableCell>严重程度</TableCell>
                <TableCell>合规状态</TableCell>
                <TableCell align="center">相关发现</TableCell>
                <TableCell align="center">操作</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {mockControls.map((c) => (
                <TableRow key={c.id} hover sx={{ cursor: 'pointer' }} onClick={() => navigate(`/compliance/${c.id}`)}>
                  <TableCell><Typography variant="body2" sx={{ fontWeight: 500, color: '#2D6BE6' }}>{c.id}</Typography></TableCell>
                  <TableCell>{c.name}</TableCell>
                  <TableCell><Chip label={c.severity} size="small" sx={{ bgcolor: 'rgba(255, 51, 51, 0.10)', color: '#E62D2D', fontSize: 11 }} /></TableCell>
                  <TableCell>
                    <Chip icon={statusIcon[c.status]} label={c.status} size="small"
                      sx={{ bgcolor: `${statusColor[c.status]}15`, color: statusColor[c.status], fontSize: 11, fontWeight: 500 }} />
                  </TableCell>
                  <TableCell align="center">
                    <Typography sx={{ fontWeight: 600, color: c.findingCount > 0 ? '#FF3333' : '#339900' }}>
                      {c.findingCount}
                    </Typography>
                  </TableCell>
                  <TableCell align="center">
                    <Button size="small" variant="outlined" sx={{ textTransform: 'none', fontSize: 12, borderRadius: 6 }}
                      onClick={(e) => { e.stopPropagation(); navigate(`/compliance/${c.id}`) }}>
                      详情
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>
    </Box>
  )
}
