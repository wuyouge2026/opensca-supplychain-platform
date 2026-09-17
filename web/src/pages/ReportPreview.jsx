import React, { useEffect, useState } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import Grid from '@mui/material/Grid'
import CircularProgress from '@mui/material/CircularProgress'
import Alert from '@mui/material/Alert'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import FileDownloadIcon from '@mui/icons-material/FileDownload'
import VisibilityIcon from '@mui/icons-material/Visibility'
import { fetchReport, getReportDownloadUrl, downloadWithAuth } from '../api/client'
import { formatDateTime } from '../utils'

export default function ReportPreview() {
  const { reportId } = useParams()
  const navigate = useNavigate()
  const [report, setReport] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    fetchReport(reportId)
      .then(setReport)
      .catch(err => setError(err.message || '加载报告失败'))
      .finally(() => setLoading(false))
  }, [reportId])

  if (loading) {
    return <Box sx={{ display: 'flex', justifyContent: 'center', py: 8 }}><CircularProgress /></Box>
  }

  if (error) {
    return (
      <Box>
        <Button startIcon={<ArrowBackIcon />} onClick={() => navigate('/reports')} sx={{ textTransform: 'none', mb: 2, color: 'text.secondary' }}>返回报告列表</Button>
        <Alert severity="error">{error}</Alert>
      </Box>
    )
  }

  const r = report || {}

  return (
    <Box>
      <Button startIcon={<ArrowBackIcon />} onClick={() => navigate('/reports')} sx={{ textTransform: 'none', mb: 2, color: 'text.secondary' }}>返回报告列表</Button>
      <Card sx={{ borderRadius: 2, mb: 2.5 }}>
        <CardContent>
          <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 2 }}>
            <Box>
              <Typography variant="h5" sx={{ fontWeight: 600 }}>{r.name}</Typography>
              <Typography variant="body2" sx={{ color: 'text.secondary', mt: 0.3 }}>生成时间: {formatDateTime(r.createdAt)}</Typography>
            </Box>
            <Box sx={{ display: 'flex', gap: 1 }}>
              <Button variant="contained" startIcon={<FileDownloadIcon />} onClick={() => downloadWithAuth(getReportDownloadUrl(reportId))} size="small" sx={{ textTransform: 'none', borderRadius: 6 }}>下载</Button>
              <Button variant="outlined" startIcon={<VisibilityIcon />} size="small" sx={{ textTransform: 'none', borderRadius: 6 }}>预览</Button>
            </Box>
          </Box>
          <Grid container spacing={2}>
            <Grid item xs={3}><Typography variant="caption" sx={{ color: 'text.secondary' }}>格式</Typography><Chip label={(r.format || 'file').toUpperCase()} size="small" variant="outlined" sx={{ fontSize: 11, mt: 0.3 }} /></Grid>
            <Grid item xs={3}><Typography variant="caption" sx={{ color: 'text.secondary' }}>状态</Typography><Chip label="已完成" size="small" sx={{ bgcolor: '#f6ffed', color: '#52C41A', fontSize: 11, mt: 0.3 }} /></Grid>
            <Grid item xs={3}><Typography variant="caption" sx={{ color: 'text.secondary' }}>扫描任务</Typography><Typography variant="body2" sx={{ fontWeight: 500 }}>#{r.scanTaskId || '--'}</Typography></Grid>
            <Grid item xs={3}><Typography variant="caption" sx={{ color: 'text.secondary' }}>对象路径</Typography><Typography variant="body2" sx={{ fontWeight: 500, wordBreak: 'break-all' }}>{r.objectKey || '--'}</Typography></Grid>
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