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
import MenuItem from '@mui/material/MenuItem'
import CircularProgress from '@mui/material/CircularProgress'
import Alert from '@mui/material/Alert'
import Divider from '@mui/material/Divider'
import List from '@mui/material/List'
import ListItem from '@mui/material/ListItem'
import ListItemText from '@mui/material/ListItemText'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import { RISK_COLORS, formatDateTime } from '../utils'
import request from '../sdk/request'

export default function RetestDetail() {
  const { retestId } = useParams()
  const navigate = useNavigate()
  const [finding, setFinding] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [retestComment, setRetestComment] = useState('')
  // 复测结论由用户显式选择（不再用备注是否非空推断——写“漏洞仍存在”也会被当成 FIXED）
  const [conclusion, setConclusion] = useState('CONFIRMED')
  const [submitting, setSubmitting] = useState(false)

  useEffect(() => {
    let mounted = true
    setLoading(true)
    request.get('/findings/' + retestId)
      .then(res => { if (mounted) setFinding(res.data) })
      .catch(err => { if (mounted) setError(err.message || '加载失败') })
      .finally(() => { if (mounted) setLoading(false) })
    return () => { mounted = false }
  }, [retestId])

  const handleSubmitResult = async () => {
    setSubmitting(true)
    try {
      const res = await request.post('/findings/' + retestId + '/review', {
        status: conclusion,
        comment: retestComment || (conclusion === 'FIXED' ? '复测通过' : '复测未通过'),
      })
      setFinding(res.data)
      alert('复测结果已提交')
    } catch (err) {
      alert('提交失败: ' + (err.message || ''))
    } finally {
      setSubmitting(false)
    }
  }

  if (loading) return <Box sx={{ display: 'flex', justifyContent: 'center', py: 8 }}><CircularProgress /></Box>
  if (error) return <Box sx={{ p: 3 }}><Alert severity="error">{error}</Alert></Box>
  if (!finding) return null

  const rc = RISK_COLORS[finding.severity] || {}
  const retests = finding.retests || []

  return (
    <Box>
      <Button startIcon={<ArrowBackIcon />} onClick={() => navigate('/retests')} sx={{ textTransform: 'none', mb: 2, color: 'text.secondary' }}>返回复测列表</Button>
      <Card sx={{ borderRadius: 2, mb: 2.5 }}>
        <CardContent>
          <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 2 }}>
            <Box>
              <Typography variant="h5" sx={{ fontWeight: 600 }}>{finding.title}</Typography>
              <Box sx={{ display: 'flex', gap: 1, mt: 0.5 }}>
                <Chip label={`#${finding.id}`} size="small" sx={{ bgcolor: 'var(--os-accent-light)', color: 'var(--os-accent)', fontSize: 11 }} />
                <Chip label={finding.severity || '--'} size="small" sx={{ bgcolor: rc.bg || '#f5f5f5', color: rc.text || '#8c8c8c', fontSize: 11 }} />
                <Chip label={finding.status || '--'} size="small" sx={{ bgcolor: '#fff7e6', color: '#FA8C16', fontSize: 11 }} />
              </Box>
            </Box>
          </Box>
          <Grid container spacing={2} sx={{ mb: 2 }}>
            <Grid item xs={3}>
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>组件</Typography>
              <Typography variant="body2" sx={{ fontWeight: 500 }}>{finding.componentName || '--'}@{finding.componentVersion || '--'}</Typography>
            </Grid>
            <Grid item xs={3}>
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>创建时间</Typography>
              <Typography variant="body2" sx={{ fontWeight: 500 }}>{finding.createdAt ? formatDateTime(finding.createdAt) : '--'}</Typography>
            </Grid>
          </Grid>

          {retests.length > 0 && (
            <>
              <Divider sx={{ my: 2 }} />
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1 }}>复测记录</Typography>
              <List dense>
                {retests.map((rt, i) => (
                  <ListItem key={rt.id || i} sx={{ bgcolor: '#FAFAFA', borderRadius: 1, mb: 0.5 }}>
                    <ListItemText
                      primary={<Typography variant="body2" sx={{ fontWeight: 500 }}>{rt.status || '--'}</Typography>}
                      secondary={<Typography variant="caption">{rt.comment}{rt.createdAt ? ` | ${formatDateTime(rt.createdAt)}` : ''}</Typography>}
                    />
                  </ListItem>
                ))}
              </List>
            </>
          )}

          <Divider sx={{ my: 2 }} />
          <TextField select fullWidth size="small" label="复测结论" value={conclusion}
            onChange={e => setConclusion(e.target.value)} sx={{ mt: 1, maxWidth: 280 }}
            inputProps={{ 'aria-label': 'retest-conclusion' }}>
            <MenuItem value="FIXED">复测通过（已修复）</MenuItem>
            <MenuItem value="CONFIRMED">问题仍存在（确认风险）</MenuItem>
          </TextField>
          <TextField fullWidth multiline rows={3} label="复测结果说明" placeholder="输入复测结果说明..." value={retestComment}
            onChange={e => setRetestComment(e.target.value)} sx={{ mt: 2 }} />
          <Box sx={{ display: 'flex', gap: 1, mt: 2 }}>
            <Button variant="contained" disabled={submitting} onClick={handleSubmitResult} sx={{ textTransform: 'none', borderRadius: 6 }}>
              {submitting ? '提交中...' : '提交复测结果'}
            </Button>
          </Box>
        </CardContent>
      </Card>
    </Box>
  )
}
