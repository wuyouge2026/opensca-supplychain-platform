import React from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import Grid from '@mui/material/Grid'
import TextField from '@mui/material/TextField'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import { STATUS_COLORS, formatDateTime } from '../utils'

const mockRetest = {
  id: 'RT-001', project: 'spring-boot-app', riskId: 'CVE-2024-1234',
  title: 'Apache Log4j 远程代码执行漏洞', severity: '高危', status: 'pending',
  tester: '王工', createdAt: '2026-06-14T09:00:00',
}

export default function RetestDetail() {
  const { retestId } = useParams()
  const navigate = useNavigate()
  const r = mockRetest
  const sc = STATUS_COLORS[r.status] || {}

  return (
    <Box>
      <Button startIcon={<ArrowBackIcon />} onClick={() => navigate('/retests')} sx={{ textTransform: 'none', mb: 2, color: 'text.secondary' }}>返回复测列表</Button>
      <Card sx={{ borderRadius: 2, mb: 2.5 }}>
        <CardContent>
          <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 2 }}>
            <Box>
              <Typography variant="h5" sx={{ fontWeight: 600 }}>{r.title}</Typography>
              <Box sx={{ display: 'flex', gap: 1, mt: 0.5 }}>
                <Chip label={r.riskId} size="small" sx={{ bgcolor: '#E6F7FF', color: '#1677FF', fontSize: 11 }} />
                <Chip label={r.severity} size="small" sx={{ bgcolor: '#fff1f0', color: '#CF1322', fontSize: 11 }} />
                <Chip label={sc.label || r.status} size="small" sx={{ bgcolor: sc.bg, color: sc.text, fontSize: 11 }} />
              </Box>
            </Box>
            <Box sx={{ display: 'flex', gap: 1 }}>
              <Button variant="contained" size="small" sx={{ textTransform: 'none', borderRadius: 6, bgcolor: '#52C41A', '&:hover': { bgcolor: '#73D13D' } }}>通过</Button>
              <Button variant="outlined" size="small" color="error" sx={{ textTransform: 'none', borderRadius: 6 }}>不通过</Button>
            </Box>
          </Box>
          <Grid container spacing={2} sx={{ mb: 2 }}>
            <Grid item xs={3}><Typography variant="caption" sx={{ color: 'text.secondary' }}>项目</Typography><Typography variant="body2" sx={{ fontWeight: 500 }}>{r.project}</Typography></Grid>
            <Grid item xs={3}><Typography variant="caption" sx={{ color: 'text.secondary' }}>测试人</Typography><Typography variant="body2" sx={{ fontWeight: 500 }}>{r.tester}</Typography></Grid>
            <Grid item xs={3}><Typography variant="caption" sx={{ color: 'text.secondary' }}>创建时间</Typography><Typography variant="body2" sx={{ fontWeight: 500 }}>{formatDateTime(r.createdAt)}</Typography></Grid>
          </Grid>
          <TextField fullWidth multiline rows={4} label="复测结果" placeholder="请输入复测结果说明..." sx={{ mt: 1 }} />
          <Box sx={{ display: 'flex', gap: 1, mt: 2 }}>
            <Button variant="contained" sx={{ textTransform: 'none', borderRadius: 6 }}>提交复测结果</Button>
          </Box>
        </CardContent>
      </Card>
    </Box>
  )
}
