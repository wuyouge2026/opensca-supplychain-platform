import React from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import Grid from '@mui/material/Grid'
import Avatar from '@mui/material/Avatar'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import BlockIcon from '@mui/icons-material/Block'
import { RISK_COLORS } from '../utils'

const mockSupplier = {
  id: 'SP-001', name: 'Apache Software Foundation', rating: 'A', score: 82, level: 'low',
  packages: 45, risks: 8, status: 'active', contact: 'dev@apache.org', website: 'https://apache.org',
  scoreHistory: [78, 80, 82, 79, 82],
}

export default function SupplierDetail() {
  const { supplierId } = useParams()
  const navigate = useNavigate()
  const s = mockSupplier
  const rc = RISK_COLORS[s.level] || {}

  return (
    <Box>
      <Button startIcon={<ArrowBackIcon />} onClick={() => navigate('/suppliers')} sx={{ textTransform: 'none', mb: 2, color: 'text.secondary' }}>返回供应商列表</Button>
      <Grid container spacing={2.5}>
        <Grid item xs={12} md={8}>
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 2, mb: 2 }}>
                <Avatar sx={{ width: 48, height: 48, bgcolor: '#2D6BE6', fontSize: 20 }}>{s.name.charAt(0)}</Avatar>
                <Box sx={{ flexGrow: 1 }}>
                  <Typography variant="h5" sx={{ fontWeight: 600 }}>{s.name}</Typography>
                  <Box sx={{ display: 'flex', gap: 1, mt: 0.5 }}>
                    <Chip label={`评级 ${s.rating}`} size="small" sx={{ bgcolor: 'rgba(51, 153, 0, 0.10)', color: '#339900', fontSize: 11 }} />
                    <Chip label={s.status === 'active' ? '正常' : '黑名单'} size="small"
                      icon={s.status !== 'active' ? <BlockIcon sx={{ fontSize: 12 }} /> : undefined}
                      sx={{ bgcolor: s.status === 'active' ? 'rgba(51, 153, 0, 0.10)' : 'rgba(255, 51, 51, 0.10)', color: s.status === 'active' ? '#339900' : '#FF3333', fontSize: 11 }} />
                  </Box>
                </Box>
                <Box sx={{ textAlign: 'right' }}>
                  <Typography variant="h3" sx={{ fontWeight: 700, color: rc.text }}>{s.score}</Typography>
                  <Typography variant="caption" sx={{ color: 'text.secondary' }}>安全评分</Typography>
                </Box>
              </Box>
              <Grid container spacing={2}>
                <Grid item xs={6}><Typography variant="caption" sx={{ color: 'text.secondary' }}>组件数量</Typography><Typography variant="body2" sx={{ fontWeight: 500 }}>{s.packages}</Typography></Grid>
                <Grid item xs={6}><Typography variant="caption" sx={{ color: 'text.secondary' }}>风险数</Typography><Typography variant="body2" sx={{ fontWeight: 500, color: s.risks > 5 ? '#FF3333' : 'inherit' }}>{s.risks}</Typography></Grid>
                <Grid item xs={6}><Typography variant="caption" sx={{ color: 'text.secondary' }}>联系方式</Typography><Typography variant="body2" sx={{ fontWeight: 500 }}>{s.contact}</Typography></Grid>
                <Grid item xs={6}><Typography variant="caption" sx={{ color: 'text.secondary' }}>网站</Typography><Typography variant="body2" sx={{ fontWeight: 500, color: '#2D6BE6' }}>{s.website}</Typography></Grid>
              </Grid>
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} md={4}>
          <Card sx={{ borderRadius: 2, height: '100%' }}>
            <CardContent>
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1 }}>评分趋势</Typography>
              <Box sx={{ display: 'flex', alignItems: 'flex-end', gap: 0.5, height: 80, justifyContent: 'center' }}>
                {s.scoreHistory.map((score, i) => (
                  <Box key={i} sx={{
                    width: 28, height: `${score * 0.8}px`, bgcolor: '#2D6BE6', borderRadius: '4px 4px 0 0',
                    display: 'flex', alignItems: 'flex-start', justifyContent: 'center', pt: 0.5,
                    transition: 'height 0.3s', minHeight: 20,
                  }}>
                    <Typography variant="caption" sx={{ color: '#fff', fontSize: 9, fontWeight: 600 }}>{score}</Typography>
                  </Box>
                ))}
              </Box>
            </CardContent>
          </Card>
        </Grid>
      </Grid>
    </Box>
  )
}
