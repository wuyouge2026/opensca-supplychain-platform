import React, { useEffect, useState } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import Grid from '@mui/material/Grid'
import TextField from '@mui/material/TextField'
import CircularProgress from '@mui/material/CircularProgress'
import Alert from '@mui/material/Alert'
import Divider from '@mui/material/Divider'
import MenuItem from '@mui/material/MenuItem'
import Select from '@mui/material/Select'
import FormControl from '@mui/material/FormControl'
import InputLabel from '@mui/material/InputLabel'
import List from '@mui/material/List'
import ListItem from '@mui/material/ListItem'
import ListItemText from '@mui/material/ListItemText'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import { RISK_COLORS, formatDateTime } from '../utils'
import request from '../sdk/request'

export default function ReviewDetail() {
  const { reviewId } = useParams()
  const navigate = useNavigate()
  const [finding, setFinding] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [reviewStatus, setReviewStatus] = useState('CONFIRMED')
  const [reviewComment, setReviewComment] = useState('')
  const [submitting, setSubmitting] = useState(false)

  useEffect(() => {
    let mounted = true
    setLoading(true)
    request.get('/findings/' + reviewId)
      .then(res => { if (mounted) setFinding(res.data) })
      .catch(err => { if (mounted) setError(err.message || '加载失败') })
      .finally(() => { if (mounted) setLoading(false) })
    return () => { mounted = false }
  }, [reviewId])

  const handleSubmit = async (status) => {
    setSubmitting(true)
    try {
      const res = await request.post('/findings/' + reviewId + '/review', {
        reviewer: '',
        status: status || reviewStatus,
        comment: reviewComment,
      })
      setFinding(res.data)
      alert('复核已提交')
    } catch (err) {
      alert('提交失败: ' + (err.message || ''))
    } finally {
      setSubmitting(false)
    }
  }

  const handleRetest = async () => {
    if (!window.confirm('发起复测？')) return
    try {
      const res = await request.post('/findings/' + reviewId + '/retest', {
        scanTaskId: null,
        comment: reviewComment || '发起复测',
      })
      setFinding(res.data)
      alert('复测已发起')
    } catch (err) {
      alert('失败: ' + (err.message || ''))
    }
  }

  if (loading) return <Box sx={{ display: 'flex', justifyContent: 'center', py: 8 }}><CircularProgress /></Box>
  if (error) return <Box sx={{ p: 3 }}><Alert severity="error">{error}</Alert></Box>
  if (!finding) return null

  const rc = RISK_COLORS[finding.severity] || {}
  const reviews = finding.reviews || []
  const lastReview = reviews.length > 0 ? reviews[0] : null

  return (
    <Box>
      <Button startIcon={<ArrowBackIcon />} onClick={() => navigate('/reviews')} sx={{ textTransform: 'none', mb: 2, color: 'text.secondary' }}>返回复核列表</Button>
      <Card sx={{ borderRadius: 2, mb: 2.5 }}>
        <CardContent>
          <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 2 }}>
            <Box>
              <Typography variant="h5" sx={{ fontWeight: 600 }}>{finding.title}</Typography>
              <Box sx={{ display: 'flex', gap: 1, mt: 0.5 }}>
                <Chip label={`#${finding.id}`} size="small" sx={{ bgcolor: 'rgba(45, 107, 230, 0.10)', color: '#2D6BE6', fontSize: 11 }} />
                <Chip label={finding.severity || '--'} size="small" sx={{ bgcolor: rc.bg || '#F2F2F2', color: rc.text || '#999999', fontSize: 11 }} />
                <Chip label={finding.status || '--'} size="small" sx={{ bgcolor: 'rgba(255, 128, 0, 0.10)', color: '#FF8000', fontSize: 11 }} />
              </Box>
            </Box>
          </Box>
          <Grid container spacing={2}>
            <Grid item xs={4}><Typography variant="caption" sx={{ color: 'text.secondary' }}>组件</Typography><Typography variant="body2" sx={{ fontWeight: 500 }}>{finding.componentName || '--'}@{finding.componentVersion || '--'}</Typography></Grid>
            <Grid item xs={4}><Typography variant="caption" sx={{ color: 'text.secondary' }}>创建时间</Typography><Typography variant="body2" sx={{ fontWeight: 500 }}>{finding.createdAt ? formatDateTime(finding.createdAt) : '--'}</Typography></Grid>
          </Grid>

          {reviews.length > 0 && (
            <>
              <Divider sx={{ my: 2 }} />
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1 }}>复核记录</Typography>
              <List dense>
                {reviews.map((rv, i) => (
                  <ListItem key={rv.id || i} sx={{ bgcolor: '#FAFAFA', borderRadius: 1, mb: 0.5 }}>
                    <ListItemText
                      primary={<Typography variant="body2" sx={{ fontWeight: 500 }}>{rv.status} {rv.reviewer ? `(${rv.reviewer})` : ''}</Typography>}
                      secondary={<Typography variant="caption">{rv.comment}{rv.createdAt ? ` | ${formatDateTime(rv.createdAt)}` : ''}</Typography>}
                    />
                  </ListItem>
                ))}
              </List>
            </>
          )}

          <Divider sx={{ my: 2 }} />
          <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1 }}>执行复核</Typography>
          <Grid container spacing={2} sx={{ mb: 2 }}>
            <Grid item xs={4}>
              <FormControl fullWidth size="small">
                <InputLabel>复核结果</InputLabel>
                <Select value={reviewStatus} label="复核结果" onChange={e => setReviewStatus(e.target.value)}>
                  <MenuItem value="CONFIRMED">确认漏洞</MenuItem>
                  <MenuItem value="FALSE_POSITIVE">标记误报</MenuItem>
                  <MenuItem value="FIXED">已修复</MenuItem>
                  <MenuItem value="WONT_FIX">不修复</MenuItem>
                </Select>
              </FormControl>
            </Grid>
          </Grid>
          <TextField fullWidth multiline rows={3} label="复核意见" placeholder="请输入复核意见..." value={reviewComment}
            onChange={e => setReviewComment(e.target.value)} sx={{ mt: 1 }} />
          <Box sx={{ display: 'flex', gap: 1, mt: 2 }}>
            <Button variant="contained" disabled={submitting} onClick={() => handleSubmit()} sx={{ textTransform: 'none', borderRadius: 6 }}>
              {submitting ? '提交中...' : '提交复核'}
            </Button>
            <Button variant="outlined" onClick={handleRetest} sx={{ textTransform: 'none', borderRadius: 6 }}>
              发起复测
            </Button>
          </Box>
        </CardContent>
      </Card>
    </Box>
  )
}
