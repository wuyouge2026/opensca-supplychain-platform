import React from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import Grid from '@mui/material/Grid'
import Tabs from '@mui/material/Tabs'
import Tab from '@mui/material/Tab'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import FileDownloadIcon from '@mui/icons-material/FileDownload'
import VisibilityIcon from '@mui/icons-material/Visibility'
import { formatDateTime } from '../utils'

const mockReport = {
  id: 'RPT-001', name: 'spring-boot-app 安全报告', project: 'spring-boot-app',
  format: 'HTML', status: '已完成', score: 72, level: 'medium',
  components: 156, findings: 23, generatedAt: '2026-06-13T14:30:00',
}

export default function ReportPreview() {
  const { reportId } = useParams()
  const navigate = useNavigate()
  const r = mockReport

  return (
    <Box>
      <Button startIcon={<ArrowBackIcon />} onClick={() => navigate('/reports')} sx={{ textTransform: 'none', mb: 2, color: 'text.secondary' }}>返回报告列表</Button>
      <Card sx={{ borderRadius: 2, mb: 2.5 }}>
        <CardContent>
          <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 2 }}>
            <Box>
              <Typography variant="h5" sx={{ fontWeight: 600 }}>{r.name}</Typography>
              <Typography variant="body2" sx={{ color: 'text.secondary', mt: 0.3 }}>生成时间: {formatDateTime(r.generatedAt)}</Typography>
            </Box>
            <Box sx={{ display: 'flex', gap: 1 }}>
              <Button variant="contained" startIcon={<FileDownloadIcon />} size="small" sx={{ textTransform: 'none', borderRadius: 6 }}>下载</Button>
              <Button variant="outlined" startIcon={<VisibilityIcon />} size="small" sx={{ textTransform: 'none', borderRadius: 6 }}>预览</Button>
            </Box>
          </Box>
          <Grid container spacing={2}>
            <Grid item xs={3}><Typography variant="caption" sx={{ color: 'text.secondary' }}>格式</Typography><Chip label={r.format} size="small" variant="outlined" sx={{ fontSize: 11, mt: 0.3 }} /></Grid>
            <Grid item xs={3}><Typography variant="caption" sx={{ color: 'text.secondary' }}>状态</Typography><Chip label={r.status} size="small" sx={{ bgcolor: '#f6ffed', color: '#52C41A', fontSize: 11, mt: 0.3 }} /></Grid>
            <Grid item xs={3}><Typography variant="caption" sx={{ color: 'text.secondary' }}>组件数</Typography><Typography variant="body2" sx={{ fontWeight: 500 }}>{r.components}</Typography></Grid>
            <Grid item xs={3}><Typography variant="caption" sx={{ color: 'text.secondary' }}>风险数</Typography><Typography variant="body2" sx={{ fontWeight: 500, color: r.findings > 10 ? '#F5222D' : 'inherit' }}>{r.findings}</Typography></Grid>
          </Grid>
        </CardContent>
      </Card>
      <Card sx={{ borderRadius: 2, minHeight: 400 }}>
        <CardContent>
          <Box sx={{ display: 'flex', justifyContent: 'center', alignItems: 'center', minHeight: 300, flexDirection: 'column' }}>
            <VisibilityIcon sx={{ fontSize: 48, color: '#D9D9D9', mb: 2 }} />
            <Typography variant="body1" sx={{ color: 'text.secondary' }}>报告预览区域</Typography>
            <Typography variant="caption" sx={{ color: 'text.secondary', mt: 0.5 }}>下载报告以查看完整内容</Typography>
          </Box>
        </CardContent>
      </Card>
    </Box>
  )
}
